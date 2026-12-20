# 🛡️ PhishGuard AI

**An intelligent phishing detection system that helps users identify suspicious URLs and phishing emails using Machine Learning and security analysis.**

## 📌 About the Project

PhishGuard AI is a web-based cybersecurity application designed to detect potential phishing threats. It combines machine learning, rule-based analysis, and threat intelligence to evaluate suspicious URLs and email content.

The application provides users with risk assessments, scan history, and a dashboard to monitor detected threats.

## ✨ Features

- **URL Phishing Detection:** Analyzes URLs using machine learning and rule-based techniques.
- **Email Phishing Detection:** Evaluates email sender information, subject, and body content.
- **Machine Learning Integration:** Uses a trained Random Forest classification model.
- **Threat Intelligence:** Integrates URLhaus threat intelligence for URL verification.
- **Risk Classification:** Categorizes results as Likely Safe, Suspicious, or Potential Danger.
- **Scan History:** Maintains records of previous URL and email scans.
- **Dashboard:** Displays scan statistics and security insights.
- **User Authentication:** Supports account registration and secure login.
- **Account Isolation:** Keeps scan records and dashboard information separate for each user.
- **Profile & Settings:** Allows users to manage their account details and password.

## 🛠️ Technologies Used

| Category | Technologies |
|---|---|
| Backend | Java, Spring Boot |
| Frontend | HTML, CSS, JavaScript, Thymeleaf |
| Database | MySQL |
| Machine Learning | Weka, Random Forest |
| Threat Intelligence | URLhaus |
| Build Tool | Maven |
| Version Control | Git, GitHub |

## ⚙️ Requirements

- Java 21 or later
- MySQL 8.0 or later
- Git
- Maven (Maven Wrapper is included)

## 🚀 Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/aish260/PhishGuard-AI.git
cd PhishGuard-AI
```

### 2. Create the database

Open MySQL and execute:

```sql
CREATE DATABASE phishguard_ai;
```

### 3. Configure environment variables

Set your database password and URLhaus authentication key.

**Windows PowerShell:**

```powershell
$env:DB_PASSWORD="your_mysql_password"
$env:URLHAUS_AUTH_KEY="your_urlhaus_key"
```

Replace the example values with your own credentials. Never upload real credentials to GitHub.

### 4. Run the application

```powershell
.\mvnw.cmd spring-boot:run
```

### 5. Open the application

Visit:

```text
http://localhost:8080
```

Create an account and start scanning suspicious URLs and emails.

## 🧠 Machine Learning

PhishGuard AI uses a trained Random Forest model to classify URLs based on extracted features.

The model is combined with rule-based risk analysis to generate a final risk score and classification.

The project includes its machine learning model and dataset in the `ml-model` directory.

## 👩‍💻 Developer

**Aishwarya M R**

B.Tech – Computer Science and Engineering

Presidency University

## 📄 License

This project is available for educational and learning purposes.