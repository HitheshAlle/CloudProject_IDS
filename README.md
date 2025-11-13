# A Hybrid Cloud Native IDS on AWS

[cite_start]This is the code repository for the B.Tech project "A Hybrid Cloud Native IDS on the Amazon Web Services (AWS) Platform" [cite: 1, 2][cite_start], submitted for the BCSE408L Cloud Computing course[cite: 1].

[cite_start]The project demonstrates a scalable, event-driven, and **zero-cost** hybrid Intrusion Detection System (IDS) built entirely on the AWS platform[cite: 183, 196].

## 🎯 Project Goal

[cite_start]The system is designed to solve the fundamental "detection gap" of singular IDS models[cite: 201]:
* [cite_start]**Signature-Based Systems (S-IDS)** are fast but blind to new, "zero-day" attacks[cite: 204].
* [cite_start]**Anomaly-Based Systems (A-IDS)** can catch new attacks but suffer from high false-positive rates[cite: 205].

[cite_start]This project implements a hybrid solution that uses **both** methods in parallel, creating a synergistic security posture where each engine covers the other's blind spot[cite: 70].

## ☁️ Architecture

The system is architected as a serverless, event-driven pipeline:

1.  [cite_start]**Ingestion & Trigger:** An analyst uploads a file (e.g., a `.pcap` or `.txt` log) to an **Amazon S3** bucket[cite: 380].
2.  [cite_start]**Orchestration:** The S3 event triggers an **AWS Lambda** function, which acts as the system's "brain"[cite: 381, 382].
3.  [cite_start]**Hybrid Routing:** The Lambda function inspects the file type and intelligently routes the task to the specialized engines in parallel[cite: 193].
4.  **Engine 1: Signature-Based (Suricata)**
    * [cite_start]The Lambda use **AWS Systems Manager (SSM) Run Command** to securely order a **t3.micro EC2** instance to scan the file[cite: 386].
    * [cite_start]The EC2 instance runs the **Suricata** IDS engine, which checks the file against a ruleset for known threats (like malware C2 IP addresses)[cite: 38, 558].
5.  **Engine 2: Anomaly-Based (SageMaker)**
    * [cite_start]If the file is a `.txt`, the Lambda sends its data to an **Amazon SageMaker** endpoint[cite: 391].
    * [cite_start]The endpoint hosts an **Autoencoder** neural network, which identifies novel threats by flagging data with a high "reconstruction error" (MSE)[cite: 41, 398].
6.  [cite_start]**Unified Alerting:** Both the Suricata EC2 instance and the SageMaker Lambda function publish their findings to a single **Amazon SNS Topic**, which sends a consolidated alert email to security analysts[cite: 47, 407].

### 💸 Zero-Cost Framework

[cite_start]A primary objective of this project was to operate at **USD $0.00**[cite: 646]. This was achieved by:
* [cite_start]Using a **t3.micro** EC2 instance (12-Month Free Tier)[cite: 294].
* [cite_start]Mitigating its 1GB RAM limit with a 2GB **swap file** to stabilize Suricata[cite: 562, 671].
* [cite_start]Using **AWS Lambda** and **Amazon SNS** (Always Free Tier)[cite: 666, 670].
* [cite_start]Using **Amazon SageMaker** (Free Trial)[cite: 281].
* [cite_start]Substituting expensive streaming services (like Kinesis) with an **S3 event trigger** for a batch-processing model[cite: 97, 673].

## 📂 Code Files

This repository contains the three key code components of the project:

* [cite_start]**`sagemaker_notebook.ipynb`**: (Appendix A.3) The Jupyter notebook used to train the Autoencoder model on the NSL-KDD dataset [cite: 86, 548][cite_start], save the processing artifacts (scaler, columns) to S3 [cite: 554][cite_start], and deploy the final model as a SageMaker endpoint[cite: 553].
* [cite_start]**`lambda_function.py`**: (Appendix A.1) The Python 3.10 code for the central AWS Lambda orchestrator[cite: 748]. [cite_start]This function handles the S3 trigger, file-type routing logic, and parallel calls to SSM and SageMaker[cite: 192, 194].
* [cite_start]**`scan.sh`**: (Appendix A.2) The Bash script placed on the Suricata EC2 server[cite: 892]. [cite_start]This script is triggered by the Lambda (via SSM) and automates the process of downloading the file from S3, running the Suricata scan, parsing the JSON log for alerts, and publishing a threat notification to SNS[cite: 226].
