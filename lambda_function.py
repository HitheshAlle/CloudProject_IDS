import json
import boto3
import pandas as pd
import io
import numpy as np
from datetime import datetime

# --- Configuration Variables ---
# !! UPDATE THESE VALUES FOR YOUR OWN DEPLOYMENT !!
S3_ARTIFACT_BUCKET = "my-ids-raw-data-nslkdd-123"
ENDPOINT_NAME = "ids-autoencoder-endpoint-v2"
AWS_REGION = "ap-south-1"
AWS_ACCOUNT_ID = "405894845197"
SNS_TOPIC_ARN = "arn:aws:sns:ap-south-1:405894845197:ids-demo-alerts"
EC2_INSTANCE_ID = "i-01a9a1035bfc6e66f"
RECONSTRUCTION_THRESHOLD = 0.05

# --- Initialize AWS Clients ---
s3 = boto3.client('s3')
sagemaker = boto3.client('runtime.sagemaker')
sns = boto3.client('sns')
ssm = boto3.client('ssm')

# --- Artifact file paths ---
COLUMNS_FILE = "model-artifacts/model_columns.json"
SCALER_MIN_FILE = "model-artifacts/scaler_min.json"
SCALER_SCALE_FILE = "model-artifacts/scaler_scale.json"

# --- Column names for the KDD.txt files ---
column_names = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root',
    'num_file_creations', 'num_shells', 'num_access_files', 'num_outbound_cmds',
    'is_host_login', 'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count',
    'dst_host_srv_count', 'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
    'dst_host_srv_rerror_rate', 'label', 'difficulty'
]

def load_artifacts():
    """Loads processing artifacts from S3 on Lambda cold start."""
    print("Loading artifacts from S3...")
    cols_obj = s3.get_object(Bucket=S3_ARTIFACT_BUCKET, Key=COLUMNS_FILE)
    cols_data = cols_obj['Body'].read().decode('utf-8')
    model_columns = json.loads(cols_data)
    
    min_obj = s3.get_object(Bucket=S3_ARTIFACT_BUCKET, Key=SCALER_MIN_FILE)
    min_data = min_obj['Body'].read().decode('utf-8')
    scaler_min = np.array(json.loads(min_data))
    
    scale_obj = s3.get_object(Bucket=S3_ARTIFACT_BUCKET, Key=SCALER_SCALE_FILE)
    scale_data = scale_obj['Body'].read().decode('utf-8')
    scaler_scale = np.array(json.loads(scale_data))
    
    print(f"Loaded {len(model_columns)} model columns and scaler values.")
    return scaler_min, scaler_scale, model_columns

# --- Load artifacts ONCE when the Lambda starts ---
scaler_min, scaler_scale, model_columns = load_artifacts()

def process_data(df_raw, model_columns, scaler_min, scaler_scale):
    """Processes raw KDD data to be ML-ready without scikit-learn."""
    if 'label' in df_raw.columns:
        df_processed = df_raw.drop(['label', 'difficulty'], axis=1, errors='ignore')
    else:
        df_processed = df_raw
    
    categorical_cols = ['protocol_type', 'service', 'flag']
    df_processed = pd.get_dummies(df_processed, columns=categorical_cols, dtype=int)
    
    # Align columns with the model
    for col in model_columns:
        if col not in df_processed.columns:
            df_processed[col] = 0
            
    df_processed = df_processed[model_columns]
    
    # Scale the data manually
    df_scaled = (df_processed.values - scaler_min) * scaler_scale
    
    return df_scaled

def post_to_sns(message_body, subject):
    """Sends a formatted alert to the SNS Topic."""
    print(f"Posting alert to SNS: {subject}")
    response = sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=subject,
        Message=message_body
    )
    return response

def lambda_handler(event, context):
    try:
        # Get S3 object info from the event
        s3_bucket = event['Records'][0]['s3']['bucket']['name']
        s3_key = event['Records'][0]['s3']['object']['key']
        
        print(f"Processing file: s3://{s3_bucket}/{s3_key}")
        
        # --- Trigger Suricata Scan (Fire and Forget) ---
        # This runs in parallel for ALL files
        try:
            print(f"Triggering Suricata scan on instance {EC2_INSTANCE_ID}...")
            ssm.send_command(
                InstanceIds=[EC2_INSTANCE_ID],
                DocumentName='AWS-RunShellScript',
                Parameters={'commands': [
                    f"/home/ubuntu/scan.sh {s3_bucket} {s3_key}"
                ]}
            )
            print("Suricata command sent.")
        except Exception as e:
            print(f"--- ERROR: Could not trigger Suricata ---")
            print(str(e))
            
        # --- Run SageMaker Scan (Only for .txt files) ---
        if s3_key.endswith('.txt'):
            print("File is a .txt, running SageMaker ML scan...")
            
            obj = s3.get_object(Bucket=s3_bucket, Key=s3_key)
            df_attack = pd.read_csv(io.BytesIO(obj['Body'].read()), header=None, names=column_names)

            print("Processing attack data for SageMaker...")
            processed_data = process_data(df_attack, model_columns, scaler_min, scaler_scale)
            
            print("Invoking SageMaker endpoint...")
            csv_payload = '\n'.join([','.join(map(str, row)) for row in processed_data])
            
            response = sagemaker.invoke_endpoint(
                EndpointName=ENDPOINT_NAME,
                ContentType='text/csv',
                Body=csv_payload
            )
            
            # Process results
            result_str = response['Body'].read().decode('utf-8')
            result_json = json.loads(result_str)
            predictions = np.array(result_json['predictions'])
            
            mse = np.mean(np.power(processed_data - predictions, 2), axis=1)
            
            print(f"Got {len(mse)} predictions. Max MSE: {np.max(mse)}")
            
            anomalies_found = np.where(mse > RECONSTRUCTION_THRESHOLD)[0]
            
            if len(anomalies_found) > 0:
                print(f"ANOMALY DETECTED! {len(anomalies_found)} connections flagged.")
                
                message_body = (
                    f"ML Anomaly Detection System Alert:\n\n"
                    f"File Processed: {s3_key}\n"
                    f"Anomalies Found: {len(anomalies_found)} connections\n"
                    f"Highest Error (MSE): {np.max(mse):.6f}\n"
                    f"Threshold: {RECONSTRUCTION_THRESHOLD}"
                )
                
                post_to_sns(message_body, "[IDS DEMO] ML ANOMALY DETECTED!")
            else:
                print("No anomalies detected by SageMaker.")
        else:
            print("File is not a .txt, skipping SageMaker ML scan.")

        return {
            'statusCode': 200,
            'body': json.dumps('All scans initiated.')
        }

    except Exception as e:
        print(f"--- FATAL ERROR ---")
        print(str(e))
        raise e