
# AI Guardian
### Intelligent AI Agent Security and Governance System

## 1. Project Overview

AI Guardian is an intelligent security and governance system designed to protect business environments from unsafe, unauthorized, or uncontrolled AI agent actions.

As AI agents become capable of interacting with external tools, APIs, and business systems, they introduce security risks such as:

- Unauthorized data access.
- Prompt injection attacks.
- Privilege escalation.
- Unauthorized tool execution.
- Sensitive information exposure.
- Uncontrolled AI agent operations.

AI Guardian introduces a centralized security and governance layer between AI agents and protected business systems.

Its primary objective is to ensure that AI agent actions are validated against deterministic security policies before execution.

## 2. System Architecture

The system follows a layered security architecture.

### Core Components

1. **AI Agents**
   - Submit requests to perform business operations.
   - Authenticate using individual API keys.
   - Never receive direct business database credentials.

2. **AI Guardian Backend**
   - Provides centralized security and governance.
   - Handles manager and administrator authentication.
   - Validates incoming requests.
   - Coordinates policy evaluation and security decisions.

3. **Security-State Database**
   - Uses SQLite initially.
   - Stores security-related application state.
   - Managed through SQLAlchemy 2.x.

4. **Internal Secure Gateway**
   - Acts as the controlled communication boundary with protected business systems.
   - Receives only authorized operations from the backend.
   - Keeps business database credentials outside the AI agent environment.

5. **Guardian LLM**
   - Provides advisory analysis.
   - May recommend escalation of suspicious situations.
   - Cannot independently override deterministic security policies.

### Architecture Flow

AI Agent
    |
    | Authenticated Request (API Key)
    v
AI Guardian Backend
    |
    v
Deterministic Policy Evaluation
    |
    +---- Guardian LLM (Advisory)
    |
    v
Authorization Decision
    |
    v
Internal Secure Gateway
    |
    v
Protected Business System

The primary AI agent never communicates directly with the protected business database.

## 3. Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| API Framework | FastAPI |
| API Server | Uvicorn |
| ORM | SQLAlchemy 2.x |
| Validation | Pydantic v2 |
| Configuration | pydantic-settings |
| Initial Security Database | SQLite |
| Manager/Admin Authentication | JWT |
| Agent Authentication | API Keys |
| Gateway Communication | HTTPX |
| Testing | pytest |

## 4. Project Setup

### Prerequisites

Install the following:

- Python 3.10 or newer.
- pip.
- Git.

Verify Python installation:

    python --version

Verify pip installation:

    python -m pip --version

### Step 1: Create a Virtual Environment

Windows:

    python -m venv venv
    venv\Scripts\activate

Linux/macOS:

    python3 -m venv venv
    source venv/bin/activate

### Step 2: Install Dependencies

    python -m pip install --upgrade pip
    pip install -r requirements.txt

### Step 3: Configure Environment Variables

Create a local environment file.

Windows PowerShell:

    Copy-Item .env.example .env

Linux/macOS:

    cp .env.example .env

Update the placeholder values in `.env` when required.

IMPORTANT:
- Never commit `.env` to Git.
- Never expose JWT secrets or authentication credentials.
- Never place business database credentials in the AI agent environment.
- Use secure, randomly generated secrets outside development.

### Step 4: Verify Installed Dependencies

    pip check

    python -c "import fastapi, sqlalchemy, pydantic, pydantic_settings, jwt, httpx; print('Dependencies verified successfully')"

## 5. Environment Configuration

The application uses environment variables to separate configuration from application code.

| Variable | Description |
|---|---|
| APP_NAME | Application name |
| APP_ENV | Application environment |
| DEBUG | Debug mode |
| API_HOST | Backend host |
| API_PORT | Backend port |
| DATABASE_URL | Security-state database connection |
| JWT_SECRET_KEY | JWT signing secret placeholder |
| JWT_ALGORITHM | JWT signing algorithm |
| ACCESS_TOKEN_EXPIRE_MINUTES | JWT expiration duration |
| INTERNAL_GATEWAY_URL | Internal secure gateway address |
| GUARDIAN_LLM_ENABLED | Enables or disables advisory LLM integration |

The `.env.example` file provides development defaults.

## 6. Security Principles

AI Guardian follows these foundational principles:

1. Least Privilege:
   Every agent receives only the permissions required for its operations.

2. Separation of Responsibilities:
   AI agents, the Guardian backend, and the secure gateway have separate responsibilities.

3. Deterministic Authorization:
   Security decisions are controlled by deterministic policies.

4. Advisory AI:
   The Guardian LLM provides recommendations but cannot independently authorize prohibited operations.

5. Credential Isolation:
   Business database credentials remain outside the primary AI agent environment.

6. Authentication Separation:
   Managers and administrators use JWT authentication, while AI agents use API keys.

7. Secure Configuration:
   Secrets and environment-specific settings are maintained outside source control.

## 7. Development Stages

The project will be implemented incrementally.

- Stage 1: Root Configuration
- Stage 2: Application Configuration and Initialization
- Stage 3: Security-State Database and ORM Models
- Stage 4: Authentication and Authorization
- Stage 5: API Agent Identity and Request Validation
- Stage 6: Deterministic Security Policy Engine
- Stage 7: Internal Secure Gateway Integration
- Stage 8: Guardian LLM Advisory Integration
- Stage 9: Monitoring, Auditing and Security Reporting
- Stage 10: Testing and Security Evaluation

Each stage will build on the previous stage without mixing unrelated responsibilities.

## 8. Development Commands

Activate the virtual environment before running commands.

Install dependencies:

    pip install -r requirements.txt

Verify dependency compatibility:

    pip check

Run dependency verification:

    python -c "import fastapi, sqlalchemy, pydantic, pydantic_settings, jwt, httpx; print('AI Guardian environment ready')"

Run automated tests when test files are introduced:

    pytest

Start the FastAPI application after its entry point is implemented:

    uvicorn main:app --reload

Note: The final command is a future development command. The API entry point and application logic have not been implemented in Stage 1.

## 9. Current Implementation Status

### Stage 1: Root Configuration

Completed configuration scope:

- Environment variable template.
- Git exclusion rules.
- Python dependency declarations.
- Project documentation.
- Architecture documentation.
- Development setup instructions.

Not implemented:

- API endpoints.
- Database models.
- Database initialization.
- Authentication mechanisms.
- Password hashing.
- HMAC signing.
- Security policy engine.
- Internal gateway.
- Guardian LLM integration.

These components belong to subsequent development stages.

---

**AI Guardian — Security Before Execution.**
