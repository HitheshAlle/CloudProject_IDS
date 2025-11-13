#!/bin/bash

# --- Configuration ---
# !! UPDATE THIS VALUE FOR YOUR OWN DEPLOYMENT !!
SNS_TOPIC_ARN="arn:aws:sns:ap-south-1:405894845197:ids-demo-alerts"
AWS_CLI_PATH="/snap/bin/aws" # Full path to AWS CLI installed via snap

# Arguments from Lambda
S3_BUCKET=$1
S3_KEY=$2

# Paths
LOG_FILE="/var/log/suricata/eve.json"
SCAN_FILE="/tmp/scanfile"
SCRIPT_LOG="/tmp/scan_log.txt"

echo "Starting scan for s3://$S3_BUCKET/$S3_KEY" > $SCRIPT_LOG

# Download the file from S3 using the full path
$AWS_CLI_PATH s3 cp "s3://$S3_BUCKET/$S3_KEY" $SCAN_FILE

# Clear old Suricata logs
sudo rm -f $LOG_FILE

# Run Suricata in "offline" mode on the downloaded file
# We must explicitly provide the config file to load our custom rules
sudo suricata -c /etc/suricata/suricata.yaml -r $SCAN_FILE -l /var/log/suricata/ >> $SCRIPT_LOG

# Check if any "alert" events exist in the log file
ALERT_COUNT=$(jq -c '. | select(.event_type=="alert")' $LOG_FILE | wc -l)
echo "$ALERT_COUNT alerts found." >> $SCRIPT_LOG

if [ $ALERT_COUNT -gt 0 ]; then
    # Get the first alert's signature
    FIRST_ALERT_SIG=$(jq -r '. | select(.event_type=="alert") | .alert.signature' $LOG_FILE | head -n 1)
    
    # Build the message
    MESSAGE_BODY="Signature-Based IDS (Suricata) Alert:\n\n"
    MESSAGE_BODY+="File Processed: $S3_KEY\n"
    MESSAGE_BODY+="Threats Found: $ALERT_COUNT\n"
    MESSAGE_BODY+="First Threat: $FIRST_ALERT_SIG"

    # Send the alert to SNS
    $AWS_CLI_PATH sns publish \
        --topic-arn "$SNS_TOPIC_ARN" \
        --subject "[IDS DEMO] SURICATA THREAT DETECTED!" \
        --message "$MESSAGE_BODY"
fi