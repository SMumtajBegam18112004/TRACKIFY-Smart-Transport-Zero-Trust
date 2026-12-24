
<p align="center">
  <img src="Trackify.png" alt="TRACKIFY Banner" width="100%">
</p>

<h1 align="center">TRACKIFY</h1>

<p align="center">
<strong>AI-Powered Secure Road Logistics Management Platform using Zero Trust Architecture</strong>
</p>

<p align="center">
Modern Logistics • Artificial Intelligence • Zero Trust Security • Security Operations Center
</p>


---

# Live Demo

| Application | URL |
|-------------|-----|
| **Admin Dashboard** | https://trackify-admin.onrender.com/admin |
| **Attack Simulation Console** | https://trackify-attacker.onrender.com |

---

# Table of Contents

- Overview
- Project Objectives
- Key Features
- Technology Stack
- System Architecture
- Project Modules
- Workflows
- Project Structure
- Running Locally
- Deployment
- Future Enhancements
- Authors
- License

---

# Overview

TRACKIFY is a web-based road logistics management platform that combines operational logistics with cybersecurity monitoring using **Zero Trust Architecture** and **Artificial Intelligence**.

The system demonstrates how logistics operations can be continuously monitored for suspicious behaviour while providing administrators with real-time visibility through a Security Operations Center (SOC).

TRACKIFY consists of two integrated applications:

- **TRACKIFY Admin Dashboard**
- **TRACKIFY Attack Simulation Console**

The **Admin Dashboard** manages logistics operations, shipment activities, fleet resources, and security monitoring.

The **Attack Simulation Console** demonstrates both legitimate logistics operations and simulated cyber attacks. These scenarios allow users to observe how Zero Trust verification, AI-based anomaly detection, and the Security Operations Center respond in real time.

Artificial Intelligence is implemented using the **Isolation Forest** algorithm to analyse operational events and estimate whether an activity represents normal or anomalous behaviour.

---

# Project Objectives

TRACKIFY was developed to demonstrate how Artificial Intelligence and Zero Trust Architecture can be integrated into modern logistics systems.

The primary objectives are:

- Manage road logistics operations from a centralized platform.
- Demonstrate Zero Trust verification concepts for operational requests.
- Detect suspicious activities using Artificial Intelligence.
- Visualize incidents through a Security Operations Center.
- Simulate both normal operations and cyber attack scenarios.
- Demonstrate automated security response following anomaly detection.

---

# Key Features

| Logistics Management | Security | Artificial Intelligence |
|----------------------|----------|-------------------------|
| Shipment Management | Zero Trust Verification | Isolation Forest |
| Fleet Management | Identity Validation | Risk Score |
| Driver Management | Authorization Decisions | Severity Prediction |
| Warehouse Operations | Incident Timeline | Behaviour Analysis |
| Live Tracking | MITRE ATT&CK Mapping | Risk Trend Graph |
| Dashboard & Reports | SOC Dashboard | Anomaly Detection |

---

# Technology Stack

| Category | Technology |
|----------|------------|
| Backend | Python, FastAPI |
| Frontend | HTML5, CSS3, JavaScript |
| Database | SQLite |
| Machine Learning | Scikit-learn (Isolation Forest) |
| Security | Zero Trust Architecture, MITRE ATT&CK |
| Deployment | Render |
| Version Control | Git & GitHub |

---

# Why TRACKIFY?

Traditional logistics systems primarily focus on shipment tracking and operational efficiency. However, they often lack integrated cybersecurity monitoring.

TRACKIFY addresses this challenge by combining logistics management with security monitoring through:

- Continuous request verification using Zero Trust principles.
- AI-driven anomaly detection using Isolation Forest.
- Real-time incident visualization.
- Security event correlation.
- Automated incident response workflows.

The platform provides a practical demonstration of how logistics and cybersecurity can operate together within a unified web application.
---

# System Architecture

```text
                           TRACKIFY PLATFORM

                   +---------------------------+
                   |  Attack Simulation Console |
                   +-------------+-------------+
                                 |
                                 |
                                 ▼
                  Zero Trust Verification Engine
                                 |
           Identity • Device • Context Validation
                                 |
                                 ▼
                  Isolation Forest Prediction Model
                                 |
                                 ▼
                    Risk Score & Severity Analysis
                                 |
               +-----------------+------------------+
               |                                    |
               ▼                                    ▼
        Normal Behaviour                  Suspicious Behaviour
               |                                    |
               ▼                                    ▼
        Continue Operation              Generate Security Incident
                                                    |
                                                    ▼
                                 Security Operations Center (SOC)
```

---

# Project Modules

The TRACKIFY platform is organized into two integrated applications that work together to demonstrate secure logistics operations and cybersecurity monitoring.

---

<details>
<summary><b>Admin Dashboard</b></summary>

The Admin Dashboard serves as the central management interface for logistics operations and security monitoring.

### Available Modules

- Dashboard
- Shipment Management
- Consignment Tracking
- Fleet Management
- Driver Management
- Warehouse Operations
- Reports
- Security Operations Center

The dashboard provides administrators with a centralized view of operational logistics and security events.

</details>

---

<details>
<summary><b>Logistics Management</b></summary>

The logistics module supports day-to-day transportation operations.

### Features

- Shipment Registration
- Shipment Status Updates
- Consignment Tracking
- Fleet Allocation
- Driver Assignment
- Warehouse Management
- Operational Reports
- Shipment Search

The logistics module is integrated with the security layer, allowing operational events to be monitored by the AI prediction engine.

</details>

---

<details>
<summary><b>Zero Trust Security</b></summary>

TRACKIFY demonstrates the Zero Trust principle:

> Never Trust, Always Verify

Before processing operational requests, the platform evaluates contextual information to determine whether the request should be accepted.

Displayed information includes:

- Identity Verification
- Authorization Status
- Context Evaluation
- Request Decision
- Trust Validation

Zero Trust events are displayed within the Security Operations Center for monitoring.

</details>

---

<details>
<summary><b>Artificial Intelligence</b></summary>

TRACKIFY uses the Isolation Forest algorithm from Scikit-learn to evaluate operational behaviour.

The AI module analyses events and predicts whether an event is:

- Normal
- Anomalous

Displayed information includes:

- Prediction
- Risk Score
- Severity
- Processing Time
- Risk Trend Graph

During attack simulations the graph rises above the threshold, indicating anomalous behaviour.

</details>

---

<details>
<summary><b>Security Operations Center (SOC)</b></summary>

The Security Operations Center provides administrators with centralized visibility into security events.

The SOC consists of four investigation panels.

## Zero Trust Stream

Displays

- Authorization Decisions
- Request Validation
- Identity Verification
- Policy Decision

---

## AI Prediction

Displays

- Isolation Forest Prediction
- Risk Score
- Severity
- Processing Time
- Risk Trend Graph

---

## Incident Timeline

Displays the complete incident lifecycle.

- Preparation
- Identification
- Containment
- Eradication
- Recovery
- Lessons Learned
- Testing

---

## MITRE ATT&CK Mapping

Displays

- Current Incident
- ATT&CK Tactic
- ATT&CK Technique
- Recommended Mitigation

The SOC updates automatically when a simulated attack is detected.

</details>

---

<details>
<summary><b>Attack Simulation Console</b></summary>

The Attack Simulation Console demonstrates both legitimate operational behaviour and simulated cyber attacks.

The purpose of the simulator is to show how Zero Trust verification and Artificial Intelligence respond under different operational conditions.

### Normal Operations

Examples include:

- Authorized User Login
- Normal File Download
- Trusted Operational Activity

Expected Result

```
Prediction : Normal

Severity : Low

Risk Score : Low
```

---

### Attack Scenarios

Supported attack demonstrations include:

- GPS Spoofing
- Insider Data Export
- Lateral Movement

When these scenarios are executed:

- Zero Trust evaluates the request.
- Isolation Forest predicts anomalous behaviour.
- The SOC generates a security incident.
- MITRE ATT&CK mapping is updated.
- Incident Timeline records the event.

</details>

---

# Artificial Intelligence

The AI prediction module is designed to demonstrate anomaly detection using operational logistics events.

Isolation Forest evaluates each event and produces:

- Prediction
- Risk Score
- Severity
- Processing Time

The Risk Trend Graph provides a visual representation of recent event evaluations.

Normal operational events remain below the alert threshold, while simulated attack events exceed the threshold and are classified as anomalous.

---

# Security Operations Center

The Security Operations Center combines multiple security views into a single dashboard.

These include:

- Zero Trust Stream
- AI Prediction
- Incident Timeline
- MITRE ATT&CK Mapping

This enables administrators to observe operational behaviour, investigate anomalies, and understand how simulated attacks progress through the system.
---

# System Workflows

<details>
<summary><b>Overall Security Workflow</b></summary>

```text
                     Operational Request
                              │
                              ▼
                 Zero Trust Verification Layer
                              │
          Identity • Device • Context Evaluation
                              │
                              ▼
                 Isolation Forest AI Prediction
                              │
                              ▼
                    Risk Score Generation
                              │
              ┌───────────────┴───────────────┐
              │                               │
              ▼                               ▼
       Normal Behaviour              Suspicious Behaviour
              │                               │
              ▼                               ▼
      Continue Operation          Generate Security Incident
                                                  │
                                                  ▼
                               Security Operations Center
```

</details>

---

<details>
<summary><b>AI Prediction Workflow</b></summary>

```text
Operational Event
        │
        ▼
Feature Extraction
        │
        ▼
Isolation Forest Model
        │
        ▼
Anomaly Score
        │
        ▼
Risk Score
        │
        ▼
Prediction
(Normal / Anomaly)
        │
        ▼
SOC Dashboard
```

</details>

---

<details>
<summary><b>Incident Response Workflow</b></summary>

```text
High-Risk Event
        │
        ▼
Generate Incident
        │
        ▼
Record Security Event
        │
        ▼
Update Zero Trust Stream
        │
        ▼
Update AI Prediction
        │
        ▼
Update Incident Timeline
        │
        ▼
Display MITRE ATT&CK Mapping
```

</details>

---

# Project Structure

```text
TRACKIFY
│
├── app/
│   ├── api/
│   ├── models/
│   ├── services/
│   ├── templates/
│   ├── static/
│   └── main.py
│
├── attack_console/
│   ├── static/
│   └── main.py
│
├── assets/
│   └── banner.png
│
├── requirements.txt
├── README.md
└── LICENSE
```

---

# Running Locally



## Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Run Admin Dashboard

```bash
uvicorn app.main:app --reload
```

Open

```
http://127.0.0.1:8000/admin
```

---

## Run Attack Simulation

```bash
uvicorn attack_console.main:app --reload --port 8081
```

Open

```
http://127.0.0.1:8081
```

---

# Deployment

TRACKIFY is deployed using **Render**.

| Service | URL |
|----------|-----|
| Admin Dashboard | https://trackify-admin.onrender.com/admin |
| Attack Simulation | https://trackify-attacker.onrender.com |

---

# Demonstration

### Normal Operation

The Attack Simulation Console executes a legitimate logistics operation.

Expected behaviour:

- Zero Trust authorizes the request.
- AI Prediction classifies the event as **Normal**.
- Risk Score remains below the alert threshold.
- No incident is generated.

---

### Attack Simulation

Supported demonstrations include:

- GPS Spoofing
- Insider Data Export
- Lateral Movement

Expected behaviour:

- Zero Trust evaluates the request.
- AI Prediction classifies the event as **Anomalous**.
- Risk Score exceeds the alert threshold.
- SOC updates automatically.
- Incident Timeline records the event.
- MITRE ATT&CK mapping displays the associated tactic and technique.

---


# License

This project is intended for **academic and educational purposes**.

---

<p align="center">

**TRACKIFY**

*Secure Logistics through Artificial Intelligence and Zero Trust Architecture*

</p>
