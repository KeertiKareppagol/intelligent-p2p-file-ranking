# Intelligent Peer-to-Peer File Ranking System

<p align="center">
  A Smart Peer-to-Peer File Sharing System with Intelligent Peer Discovery, Network Monitoring, and Performance-Based Ranking.
</p>

---

## 📌 Project Overview

The **Intelligent Peer-to-Peer File Ranking System** is a web-based application designed to improve the process of peer selection in Peer-to-Peer (P2P) file-sharing networks.

In a traditional P2P network, multiple peers may have the same file available. Selecting a suitable peer can be challenging because peers may differ in network performance, availability, and workload.

This project aims to address this challenge by discovering available peers, evaluating their network-related information, and presenting peer rankings to help identify suitable peers for file sharing.

The application combines a React-based frontend, a FastAPI backend, MongoDB database, and a dedicated network engine.

## 🎯 Project Objectives

- Develop a peer-to-peer file-sharing application.
- Discover and manage available peers in the network.
- Evaluate peer-related network conditions.
- Rank peers based on performance-related parameters.
- Support file transfer between peers.
- Verify file integrity during transfer.
- Provide a user-friendly dashboard for monitoring peers and transfers.

## ✨ Key Features

### 1. Peer Discovery
Discover and register peers participating in the P2P network.

### 2. Intelligent Peer Ranking
Display peer rankings based on network and performance-related information.

### 3. File Management
Provide an interface for accessing and managing available files.

### 4. File Transfer
Support file-sharing operations between peers.

### 5. Network Monitoring
Monitor peer and network-related information through the application dashboard.

### 6. File Integrity
Include integrity-related functionality to help verify transferred files.

### 7. User Authentication
Provide user authentication using JWT and password hashing.

### 8. Interactive Dashboard
Display application information through a React-based user interface.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19 |
| Build Tool | Vite |
| Routing | React Router 7 |
| Icons | Lucide React |
| Backend | Python |
| Backend Framework | FastAPI |
| API Server | Uvicorn |
| Database | MongoDB |
| Database Driver | PyMongo |
| Authentication | JWT |
| Password Hashing | Argon2 |
| Environment Configuration | python-dotenv |
| Version Control | Git and GitHub |

## 🏗️ System Architecture

The application consists of four major parts:

1. **Frontend:** Provides the user interface and communicates with the backend.
2. **Backend:** Handles application APIs, authentication, and application logic.
3. **Database:** MongoDB stores application data.
4. **Network Engine and Peer Agent:** Provide peer-related discovery, communication, integrity, and transfer functionality.

### Architecture Diagram

```text
                 USER
                   |
                   v
          REACT FRONTEND
           (Vite + React)
                   |
                   | HTTP API Requests
                   v
           FASTAPI BACKEND
                   |
          +--------+--------+
          |        |        |
          v        v        v
       MongoDB  Peer Agent  Network Engine
                             |
                 +-----------+-----------+
                 |           |           |
                 v           v           v
              Discovery  Integrity   Transfer
                             |
                             v
                          Protocol
```

## 🔄 System Workflow

The general workflow of the application is:

```text
       User Registration / Login
                  |
                  v
          Access Dashboard
                  |
                  v
           Peer Discovery
                  |
                  v
          Peer Registration
                  |
                  v
       Collect Peer Information
                  |
                  v
           Peer Evaluation
                  |
                  v
            Peer Ranking
                  |
                  v
          Select Suitable Peer
                  |
                  v
            File Transfer
                  |
                  v
          Integrity Verification
```

## ⚙️ Core Network Modules

The backend contains a dedicated `network_engine` package with the following modules:

| Module | Responsibility |
|---|---|
| `discovery.py` | Peer discovery functionality |
| `integrity.py` | File integrity-related operations |
| `interface.py` | Network interface functionality |
| `protocol.py` | Communication protocol functionality |
| `transfer.py` | File-transfer functionality |

The backend also contains `peer_agent.py` for peer-side functionality.

## 📂 Project Structure

```text
intelligent-p2p-file-ranking/
│
├── backend/
│   ├── main.py
│   ├── peer_agent.py
│   ├── requirements.txt
│   │
│   └── network_engine/
│       ├── __init__.py
│       ├── discovery.py
│       ├── integrity.py
│       ├── interface.py
│       ├── protocol.py
│       ├── transfer.py
│       │
│       └── tests/
│           ├── __init__.py
│           ├── test_discovery.py
│           ├── test_e1_scenarios.py
│           ├── test_integrity.py
│           ├── test_interface.py
│           ├── test_protocol.py
│           └── test_transfer.py
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── assets/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── api.js
│   │   ├── App.jsx
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.jsx
│   │
│   ├── package.json
│   ├── package-lock.json
│   └── vite.config.js
│
├── .gitignore
├── package-lock.json
└── README.md
```

## 🚀 Installation and Setup

### Prerequisites

Make sure the following software is installed:

- Python 3.10 or later
- Node.js and npm
- MongoDB or MongoDB Atlas account
- Git
- Visual Studio Code (recommended)

### Step 1: Clone the Repository

```bash
git clone https://github.com/KeertiKareppagol/intelligent-p2p-file-ranking.git
```

Navigate to the project folder:

```bash
cd intelligent-p2p-file-ranking
```

### Step 2: Backend Setup

Navigate to the backend directory:

```bash
cd backend
```

Create a Python virtual environment:

```bash
python -m venv .venv
```

Activate the virtual environment on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

### Step 3: Configure Environment Variables

Create a `.env` file inside the `backend` directory.

Add the following variables:

```env
MONGODB_URI=your_mongodb_connection_string
JWT_SECRET_KEY=your_jwt_secret_key
PEER_AGENT_SECRET=your_peer_agent_secret
FRONTEND_URL=http://localhost:5173
```

Replace the placeholder values with your actual configuration.

**Important:** Never upload your `.env` file, database credentials, or secret keys to GitHub.

### Step 4: Run the Backend

From the `backend` directory, execute:

```bash
uvicorn main:app --reload
```

Backend address:

```text
http://127.0.0.1:8000
```

FastAPI interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### Step 5: Frontend Setup

Open another terminal in the project root and navigate to the frontend directory:

```bash
cd frontend
```

Install frontend dependencies:

```bash
npm install
```

Create a `.env` file inside the `frontend` directory if you need to configure a different backend URL:

```env
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Start the frontend development server:

```bash
npm run dev
```

Open the local URL displayed in the terminal, usually:

```text
http://localhost:5173
```

## 🧪 Testing

The backend includes automated tests for the network engine modules.

To execute the tests, navigate to the backend directory, activate your virtual environment, and run:

```bash
python -m unittest discover -s network_engine/tests -v
```

The test suite covers:

- Peer discovery
- Network scenarios
- File integrity
- Network interface functionality
- Communication protocol
- File transfer

## 🔐 Security

The project includes the following security-related components:

- JWT-based user authentication.
- Password hashing using Argon2.
- Environment-based configuration for sensitive values.
- A separate secret for peer-agent authentication.

Sensitive configuration values should be stored locally in environment files and excluded from version control.

## 🔮 Future Enhancements

- Improve peer-ranking algorithms.
- Enhance real-time network monitoring.
- Improve file-transfer reliability and efficiency.
- Expand peer discovery mechanisms.
- Support testing with larger numbers of peers.
- Improve the application dashboard.
- Add more comprehensive performance evaluation.

## 👩‍💻 Contributors

Developed as an academic mini-project by the project team.

## 📌 Project Information

**Project Title:** Intelligent Peer-to-Peer File Ranking System

**Domain:** Computer Networks, Peer-to-Peer Computing, and Web Development

**Institution:** KLE Technological University

**Repository:** [GitHub Repository](https://github.com/KeertiKareppagol/intelligent-p2p-file-ranking)

---

<p align="center">
  <b>Intelligent Peer-to-Peer File Ranking System</b><br>
  Making peer selection smarter for efficient file sharing.
</p>