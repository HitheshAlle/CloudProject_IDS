# A Hybrid Cloud Native IDS on AWS

This repository contains the B.Tech project code for "A Hybrid Cloud Native IDS on the Amazon Web Services (AWS) Platform" (BCSE408L Cloud Computing).

The project demonstrates a scalable, event-driven, and **zero-cost** hybrid Intrusion Detection System (IDS) built entirely on the AWS platform.

---

## 🎯 Project Goal

The system is designed to solve the fundamental "detection gap" of singular IDS models:
* **Signature-Based Systems (S-IDS)** are fast but blind to new, "zero-day" attacks.
* **Anomaly-Based Systems (A-IDS)** can catch new attacks but suffer from high false-positive rates.

This project implements a hybrid solution that uses **both** methods in parallel, creating a synergistic security posture where each engine covers the other's blind spot.

---

## ☁️ System Architecture

The system is architected as a serverless, event-driven pipeline:

1.  **Ingestion & Trigger:** An analyst uploads a file (e.g., a `.pcap` or `.txt` log) to an **Amazon S3** bucket.
2.  **Orchestration:** The S3 event triggers an **AWS Lambda** function, which acts as the system's "brain".
3.  **Hybrid Routing:** The Lambda function inspects the file type and intelligently routes the task to the specialized engines in parallel.
4.  **Engine 1: Signature-Based (Suricata)**
    * The Lambda uses **AWS Systems Manager (SSM) Run Command** to securely order a **t3.micro EC2** instance to scan the file.
    * The EC2 instance runs the **Suricata** IDS engine, which checks the file against a ruleset for known threats (like malware C2 IP addresses).
5.  **Engine 2: Anomaly-Based (SageMaker)**
    * If the file is a `.txt`, the Lambda sends its data to an **Amazon SageMaker** endpoint.
    * The endpoint hosts an **Autoencoder** neural network, which identifies novel threats by flagging data with a high "reconstruction error" (MSE).
6.  **Unified Alerting:** Both the Suricata EC2 instance and the SageMaker Lambda function publish their findings to a single **Amazon SNS Topic**, which sends a consolidated alert email to security analysts.

---

## 💸 Zero-Cost Framework

A primary objective of this project was to operate at **USD $0.00**. This was achieved by:
* Using a **t3.micro** EC2 instance (12-Month Free Tier).
* Mitigating its 1GB RAM limit with a 2GB **swap file** to stabilize Suricata.
* Using **AWS Lambda** and **Amazon SNS** (Always Free Tier).
* Using **Amazon SageMaker** (Free Trial).
* Substituting expensive streaming services (like Kinesis) with an **S3 event trigger** for a batch-processing model.

---

## 📂 Code Files

This repository contains the three key code components of the project:

* **`sagemaker_notebook.ipynb`**: The Jupyter notebook used to train the Autoencoder model on the NSL-KDD dataset, save the processing artifacts (scaler, columns) to S3, and deploy the final model as a SageMaker endpoint.
* **`lambda_function.py`**: The Python 3.10 code for the central AWS Lambda orchestrator. This function handles the S3 trigger, file-type routing logic, and parallel calls to SSM and SageMaker.
* **`scan.sh`**: The Bash script placed on the Suricata EC2 server. This script is triggered by the Lambda (via SSM) and automates the process of downloading the file from S3, running the Suricata scan, parsing the JSON log for alerts, and publishing a threat notification to SNS.
