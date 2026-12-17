
import os
import hashlib
import jwt
import secrets
from pathlib import Path
# from uuid import uuid4
from uuid import uuid4, uuid5, NAMESPACE_URL
from datetime import datetime, timezone, timedelta

from fastapi import (
    FastAPI,
    HTTPException,
    UploadFile,
    File,
    Form,
    Depends,
    Header,
    WebSocket,
    WebSocketDisconnect
)

from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from pydantic import BaseModel, Field
from pymongo import MongoClient
from pymongo.errors import PyMongoError
from dotenv import load_dotenv
from pwdlib import PasswordHash


# ==========================================
# ENVIRONMENT VARIABLES
# ==========================================

load_dotenv()

MONGODB_URI = os.getenv("MONGODB_URI")
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
PEER_AGENT_SECRET = os.getenv("PEER_AGENT_SECRET")

# ==========================================
# APPLICATION
# ==========================================

app = FastAPI(
    title="PeerRank API",
    version="2.2.0"
)
# ==========================================
# WEBRTC SIGNALING MANAGER
# ==========================================

class SignalingManager:

    def __init__(self):
        self.connections = {}

    async def connect(self, peer_id: str, websocket: WebSocket):
        self.connections[peer_id] = websocket

    def disconnect(self, peer_id: str, websocket: WebSocket):
        if self.connections.get(peer_id) is websocket:
            self.connections.pop(peer_id, None)

    async def send_to_peer(self, peer_id: str, message: dict):

        websocket = self.connections.get(peer_id)

        if not websocket:
            return False

        await websocket.send_json(message)
        return True


signaling_manager = SignalingManager()
# ==========================================
# WEBRTC SIGNALING WEBSOCKET
# ==========================================

@app.websocket("/ws/signaling")
async def websocket_signaling(websocket: WebSocket):

    await websocket.accept()

    peer_id = None

    try:
        # First message must authenticate the browser
        auth_data = await websocket.receive_json()

        if auth_data.get("type") != "auth":
            await websocket.close(code=1008)
            return

        token = auth_data.get("token")
        device_id = auth_data.get("device_id")

        if not isinstance(token, str) or not isinstance(device_id, str):
            await websocket.close(code=1008)
            return

        if not 16 <= len(device_id) <= 100:
            await websocket.close(code=1008)
            return

        # Verify JWT
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = payload.get("sub")

        if not user_id:
            await websocket.close(code=1008)
            return

        # Verify user exists
        user = get_users_collection().find_one({
            "id": user_id
        })

        if not user:
            await websocket.close(code=1008)
            return

        # Identify this browser
        peer_id = str(
            uuid5(
                NAMESPACE_URL,
                f"peerrank:{user_id}:{device_id}"
            )
        )

        # Ensure this browser is registered
        peer = get_peers_collection().find_one({
            "_id": peer_id,
            "owner_id": user_id
        })

        if not peer:
            await websocket.close(code=1008)
            return

        await signaling_manager.connect(peer_id, websocket)
        print("SIGNALING PEER CONNECTED:", peer_id)


        await websocket.send_json({
            "type": "ready",
            "peer_id": peer_id
        })

        # Receive signaling messages
        while True:

            message = await websocket.receive_json()

            message_type = message.get("type")
            target_peer_id = message.get("target_peer_id")
            signal_payload = message.get("payload")

            allowed_types = [
                "offer",
                "answer",
                "ice-candidate"
            ]

            if message_type not in allowed_types:
                await websocket.send_json({
                    "type": "error",
                    "message": "Invalid signaling message type."
                })
                continue

            if not isinstance(target_peer_id, str):
                await websocket.send_json({
                    "type": "error",
                    "message": "Invalid target peer."
                })
                continue

            if not isinstance(signal_payload, dict):
                await websocket.send_json({
                    "type": "error",
                    "message": "Invalid signaling payload."
                })
                continue

            # Verify target peer
            target = get_peers_collection().find_one({
                "_id": target_peer_id
            })

            if not target:
                await websocket.send_json({
                    "type": "error",
                    "message": "Target peer not found."
                })
                continue

            # Check target's last heartbeat
            last_seen = target.get("last_seen")

            if isinstance(last_seen, str):
                last_seen = datetime.fromisoformat(
                    last_seen.replace("Z", "+00:00")
                )

            if not isinstance(last_seen, datetime):
                continue

            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(
                    tzinfo=timezone.utc
                )

            elapsed = (
                datetime.now(timezone.utc) - last_seen
            ).total_seconds()

            if elapsed > 60:
                await websocket.send_json({
                    "type": "error",
                    "message": "Target peer is offline."
                })
                continue

            # Forward message to target browser
            print("SIGNALING MESSAGE TYPE:", message_type)
            print("SENDER PEER ID:", peer_id)
            print("TARGET PEER ID:", target_peer_id)
            print("TARGET CONNECTED:", target_peer_id in signaling_manager.connections)
            
            delivered = await signaling_manager.send_to_peer(
                target_peer_id,
                {
                    "type": message_type,
                    "from_peer_id": peer_id,
                    "payload": signal_payload
                }
            )

            await websocket.send_json({
                "type": "sent" if delivered else "error",
                "message": (
                    "Signaling message delivered."
                    if delivered
                    else "Target browser is not connected."
                )
            })

    except WebSocketDisconnect:
        pass

    except jwt.InvalidTokenError:
        await websocket.close(code=1008)

    except (ValueError, TypeError):
        await websocket.close(code=1008)

    finally:
        if peer_id:
            signaling_manager.disconnect(peer_id, websocket)
# ==========================================
# PASSWORD SECURITY
# ==========================================

password_hash = PasswordHash.recommended()


# ==========================================
# JWT SETTINGS
# ==========================================

JWT_ALGORITHM = "HS256"
JWT_ACCESS_TOKEN_EXPIRE_MINUTES = 30


def create_access_token(user_id: str):

    if not JWT_SECRET_KEY:
        raise HTTPException(
            status_code=500,
            detail="JWT_SECRET_KEY is missing from .env"
        )

    expire = datetime.now(timezone.utc) + timedelta(
        minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": user_id,
        "exp": expire
    }

    token = jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM
    )

    return token
# ==========================================
# JWT TOKEN VERIFICATION
# ==========================================

security = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):

    if not JWT_SECRET_KEY:
        raise HTTPException(
            status_code=500,
            detail="JWT_SECRET_KEY is missing."
        )

    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = payload.get("sub")

        if not user_id:
            raise HTTPException(
                status_code=401,
                detail="Invalid authentication token."
            )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token."
        )

    try:
        user = get_users_collection().find_one({
            "id": user_id
        })

        if not user:
            raise HTTPException(
                status_code=401,
                detail="User account not found."
            )

        return {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "role": user.get("role", "user")
        }

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not verify user."
        )
# ==========================================
# ADMIN AUTHORIZATION
# ==========================================

def require_admin(
    current_user: dict = Depends(get_current_user)
):
    if (
        current_user["email"].lower() != "admin@gmail.com"
        or current_user.get("role") != "admin"
    ):
        raise HTTPException(
            status_code=403,
            detail="Only the administrator can perform this action."
        )

    return current_user
# ==========================================
# PEER AGENT AUTHENTICATION
# ==========================================

def verify_peer_agent(
    agent_secret: str = Header(
        default="",
        alias="X-Peer-Agent-Secret"
    )
):
    if not PEER_AGENT_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Peer agent secret is not configured."
        )

    if not agent_secret or not secrets.compare_digest(
        agent_secret,
        PEER_AGENT_SECRET
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid peer agent authentication."
        )

    return True
# ==========================================
# CORS CONFIGURATION
# ==========================================

FRONTEND_URL = os.getenv(
    "FRONTEND_URL",
    "http://localhost:5173"
)

ALLOWED_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in FRONTEND_URL.split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



# ==========================================
# FILE STORAGE
# ==========================================

UPLOAD_DIR = Path(__file__).resolve().parent / "uploads"

UPLOAD_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# ==========================================
# MONGODB CONNECTION
# ==========================================

client = None


def get_database():

    global client

    if not MONGODB_URI:
        raise HTTPException(
            status_code=500,
            detail="MONGODB_URI is missing. Check your .env file."
        )

    try:

        if client is None:
            client = MongoClient(
                MONGODB_URI,
                serverSelectionTimeoutMS=5000
            )

        client.admin.command("ping")

        return client["peerrank"]

    except PyMongoError as e:

        print("MONGODB CONNECTION ERROR:", type(e).__name__, str(e))

        client = None

        raise HTTPException(
            status_code=503,
            detail="MongoDB connection failed. Check Atlas settings."
        )


# ==========================================
# DATABASE COLLECTIONS
# ==========================================

def get_peers_collection():
    return get_database()["peers"]


def get_files_collection():
    return get_database()["files"]


def get_users_collection():
    return get_database()["users"]


# ==========================================
# USER MODELS
# ==========================================

class UserRegistration(BaseModel):

    name: str = Field(
        min_length=2,
        max_length=100
    )

    email: str

    password: str = Field(
        min_length=8,
        max_length=128
    )


class UserLogin(BaseModel):

    email: str
    password: str

class ProfileUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str


class ChangePassword(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)



# ==========================================
# USER REGISTRATION
# ==========================================

@app.post("/auth/register")
def register_user(data: UserRegistration):

    collection = get_users_collection()

    name = data.name.strip()
    email = data.email.strip().lower()

    if not name:
        raise HTTPException(
            status_code=400,
            detail="Name cannot be empty."
        )

    if not email:
        raise HTTPException(
            status_code=400,
            detail="Email cannot be empty."
        )

    try:

        # Check existing email
        existing_user = collection.find_one({
            "email": email
        })

        if existing_user:
            raise HTTPException(
                status_code=409,
                detail="Email already registered."
            )

        # Hash password using Argon2
        hashed_password = password_hash.hash(
            data.password
        )

        # Create user
        user = {
            "id": str(uuid4()),
            "name": name,
            "email": email,
            "password_hash": hashed_password,
            "role": (
    "admin"
    if email == "admin@gmail.com"
    else "user"
),
            "created_at": datetime.now(
                timezone.utc
            ).isoformat()
            
        }

        collection.insert_one(user)

        return {
            "message": "Account created successfully.",
            "user": {
                "id": user["id"],
                "name": user["name"],
                "email": user["email"]
            }
        }

    except PyMongoError:

        raise HTTPException(
            status_code=500,
            detail="Could not create account."
        )


# ==========================================
# USER LOGIN
# ==========================================

@app.post("/auth/login")
def login_user(data: UserLogin):

    collection = get_users_collection()

    email = data.email.strip().lower()

    try:

        # Find user
        user = collection.find_one({
            "email": email
        })

        if not user:
            raise HTTPException(
                status_code=401,
                detail="Invalid email or password."
            )

        # Verify password
        if not password_hash.verify(
            data.password,
            user["password_hash"]
        ):

            raise HTTPException(
                status_code=401,
                detail="Invalid email or password."
            )

        # Generate JWT token
        access_token = create_access_token(
            user["id"]
        )

        return {
            "message": "Login successful.",
            "access_token": access_token,
            "token_type": "bearer",
            "user": {
                "id": user["id"],
                "name": user["name"],
                "email": user["email"]
            }
        }

    except PyMongoError:

        raise HTTPException(
            status_code=500,
            detail="Could not process login."
        )


# ==========================================
# HOME
# ==========================================

@app.get("/")
def home():

    return {
        "message": "PeerRank API is running",
        "status": "success",
        "database": "MongoDB Atlas"
    }
# ==========================================
# GET CURRENT AUTHENTICATED USER
# ==========================================

@app.get("/auth/me")
def get_my_account(
    current_user: dict = Depends(get_current_user)
):

    return {
        "message": "Authentication successful.",
        "user": current_user
    }



# ==========================================
# GET COMPLETE USER PROFILE
# ==========================================

@app.get("/auth/profile")
def get_profile(
    current_user: dict = Depends(get_current_user)
):
    user = get_users_collection().find_one(
        {"id": current_user["id"]},
        {"_id": 0, "password_hash": 0}
    )

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found."
        )

    peers = list(
        get_peers_collection().find(
            {"owner_id": current_user["id"]},
            {
                "_id": 1,
                "peer_name": 1,
                "device_id": 1,
                "status": 1,
                "last_seen": 1
            }
        )
    )

    return {
        "user": user,
        "devices": [
            {
                "peer_id": str(peer["_id"]),
                "device_id": peer.get("device_id", ""),
                "device_name": peer.get("peer_name", "Unknown device"),
                "status": peer.get("status", "Unknown"),
                "last_seen": peer.get("last_seen")
            }
            for peer in peers
        ]
    }


# ==========================================
# UPDATE USER PROFILE
# ==========================================

@app.put("/auth/profile")
def update_profile(
    data: ProfileUpdate,
    current_user: dict = Depends(get_current_user)
):
    name = data.name.strip()
    email = data.email.strip().lower()

    if not name or not email:
        raise HTTPException(
            status_code=400,
            detail="Name and email are required."
        )

    users = get_users_collection()

    existing = users.find_one({
        "email": email,
        "id": {"$ne": current_user["id"]}
    })

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Email is already registered."
        )

    users.update_one(
        {"id": current_user["id"]},
        {
            "$set": {
                "name": name,
                "email": email
            }
        }
    )

    return {
        "message": "Profile updated successfully.",
        "user": {
            "id": current_user["id"],
            "name": name,
            "email": email
        }
    }


# ==========================================
# CHANGE PASSWORD
# ==========================================

@app.post("/auth/change-password")
def change_password(
    data: ChangePassword,
    current_user: dict = Depends(get_current_user)
):
    users = get_users_collection()

    user = users.find_one({
        "id": current_user["id"]
    })

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found."
        )

    if not password_hash.verify(
        data.current_password,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=400,
            detail="Current password is incorrect."
        )

    if data.current_password == data.new_password:
        raise HTTPException(
            status_code=400,
            detail="New password must be different."
        )

    users.update_one(
        {"id": current_user["id"]},
        {
            "$set": {
                "password_hash": password_hash.hash(
                    data.new_password
                )
            }
        }
    )

    return {
        "message": "Password changed successfully."
    }
# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    get_database()

    return {
        "status": "healthy",
        "database": "connected"
    }


# ==========================================
# PEER REGISTRATION MODEL
# ==========================================

class PeerRegistration(BaseModel):

    peer_name: str
    ip_address: str

    response_time_ms: float = Field(ge=0)

    upload_speed_mbps: float = Field(ge=0)

    availability: float = Field(
        ge=0,
        le=100
    )

    active_transfers: int = Field(
        default=0,
        ge=0
    )
# ==========================================
# BROWSER PEER MODEL
# ==========================================
class BrowserPeerHeartbeat(BaseModel):
    device_id: str = Field(min_length=16, max_length=100)

    peer_name: str = Field(
        default="Browser peer",
        min_length=2,
        max_length=100
    )

    discoverable: bool = True

    response_time_ms: float = Field(
        default=0,
        ge=0,
        le=60000
    )
    upload_speed_mbps: float = Field(
    default=0,
    ge=0,
    le=100000
)

# ==========================================
# AUTOMATIC BROWSER PEER REGISTRATION
# ==========================================


# ==========================================
# PEER PERFORMANCE SCORE
# ==========================================

def calculate_peer_score(peer):

    response_time = max(
        0,
        float(peer.get("response_time_ms", 0))
    )

    upload_speed = max(
        0,
        float(peer.get("upload_speed_mbps", 0))
    )

    availability = min(
        100,
        max(0, float(peer.get("availability", 0)))
    )

    active_transfers = max(
        0,
        int(peer.get("active_transfers", 0))
    )

    # Individual scores
    latency_score = 100 / (1 + response_time / 100)

    speed_score = min(
        100,
        upload_speed * 10
    )

    availability_score = availability

    workload_score = max(
        0,
        100 - active_transfers * 20
    )

    # Weighted final score
    final_score = (
        latency_score * 0.30
        + speed_score * 0.30
        + availability_score * 0.25
        + workload_score * 0.15
    )

    return {
        "latency_score": round(latency_score, 2),
        "speed_score": round(speed_score, 2),
        "availability_score": round(availability_score, 2),
        "workload_score": round(workload_score, 2),
        "final_score": round(final_score, 2)
    }


# ==========================================
# REGISTER PEER
# ==========================================

@app.post("/peers/register")
def register_peer(
    data: PeerRegistration,
    current_user: dict = Depends(get_current_user)
):

    collection = get_peers_collection()

    peer_id = str(uuid4())

    peer = {
    "id": peer_id,
    "owner_id": current_user["id"],
    **data.model_dump(),
    "peer_name": current_user["name"],
    "status": "Online",
    "last_seen": datetime.now(
        timezone.utc
    ).isoformat()
}
    try:

        collection.insert_one({
            "_id": peer_id,
            **peer
        })

        return {
            "message": "Peer registered successfully",
            "peer": peer
        }

    except PyMongoError:

        raise HTTPException(
            status_code=500,
            detail="Could not save peer to MongoDB."
        )


# ==========================================
# PEER HEARTBEAT
# ==========================================

@app.post("/peers/browser/heartbeat")
def browser_peer_heartbeat(
    data: BrowserPeerHeartbeat,
    current_user: dict = Depends(get_current_user)
):
    collection = get_peers_collection()

    peer_id = str(
        uuid5(
            NAMESPACE_URL,
            f"peerrank:{current_user['id']}:{data.device_id}"
        )
    )

    existing_peer = collection.find_one({
        "_id": peer_id,
        "admin_disabled": True
    })

    if existing_peer:
        raise HTTPException(
            status_code=403,
            detail="This peer has been disabled by the administrator."
        )

    current_time = datetime.now(timezone.utc).isoformat()

    peer = {
        "id": peer_id,
        "owner_id": current_user["id"],
        "device_id": data.device_id,
        "peer_name": current_user["name"],
        
        "discoverable": data.discoverable,
        "response_time_ms": data.response_time_ms,
        "upload_speed_mbps": data.upload_speed_mbps,
        "availability": 100,
        "active_transfers": 0,
        "status": "Online",
        "last_seen": current_time
    }

    try:
        collection.update_one(
            {"_id": peer_id},
            {
                "$set": {
                    key: value
                    for key, value in peer.items()
                    if key != "id"
                },
                "$setOnInsert": {
                    "_id": peer_id
                }
            },
            upsert=True
        )

        return {
            "message": "Browser peer is online",
            "peer": {
                "id": peer_id,
                "peer_name": peer["peer_name"],
                "discoverable": peer["discoverable"],
                "status": "Online",
                "last_seen": current_time
            }
        }

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not register browser peer."
        )
# ==========================================
# GET ALL PEERS
# UPDATE ONLINE / OFFLINE STATUS
# ==========================================


# ==========================================
# GET ALL DISCOVERABLE PEERS
# UPDATE ONLINE / OFFLINE STATUS
# ==========================================


# ==========================================
# GET ALL DISCOVERABLE PEERS
# UPDATE ONLINE / OFFLINE STATUS
# ==========================================



@app.get("/peers")
def get_peers(
    current_user: dict = Depends(get_current_user)
):
    collection = get_peers_collection()

    try:
        now = datetime.now(timezone.utc)

        # Show peers seen within the last 24 hours
        MAX_OFFLINE_SECONDS = 24 * 60 * 60

        peers = list(
    collection.find(
        {},
        {
            "_id": 1,
            "id": 1,
            "owner_id": 1,
            "device_id": 1,
            "peer_name": 1,
            "response_time_ms": 1,
            "upload_speed_mbps": 1,
            "availability": 1,
            "active_transfers": 1,
            "status": 1,
            "last_seen": 1,
            "discoverable": 1
        }
    )
)

        # Get usernames
        users = list(
            get_users_collection().find(
                {},
                {
                    "_id": 0,
                    "id": 1,
                    "name": 1
                }
            )
        )

        user_names = {
            user["id"]: user["name"]
            for user in users
            if user.get("id") and user.get("name")
        }


                # Remove duplicate records for the same user's device
        latest_device_peers = {}

        for peer in peers:

            device_id = peer.get("device_id")
            owner_id = peer.get("owner_id")

            # Keep legacy peers separately
            if not device_id or not owner_id:
                continue

            # Same device belonging to the same account
            device_key = (owner_id, device_id)

            if device_key not in latest_device_peers:
                latest_device_peers[device_key] = peer
                continue

            existing_time = str(
                latest_device_peers[device_key].get(
                    "last_seen", ""
                )
            )

            current_time = str(
                peer.get("last_seen", "")
            )

            if current_time > existing_time:
                latest_device_peers[device_key] = peer

        # Keep legacy peers without device IDs
        legacy_peers = [
            peer for peer in peers
            if not peer.get("device_id")
            or not peer.get("owner_id")
        ]

        peers = (
            list(latest_device_peers.values())
            + legacy_peers
        )

        public_peers = []

  


        for peer in peers:

            # Ignore peers that are not discoverable
            if peer.get("discoverable", True) is False:
                continue

            peer_id = peer.get("id") or str(peer["_id"])

            last_seen = peer.get("last_seen")

            # Ignore peers without a valid last_seen value
            if not last_seen:
                continue

            try:
                if isinstance(last_seen, datetime):
                    last_seen_time = last_seen
                else:
                    last_seen_time = datetime.fromisoformat(
                        str(last_seen).replace("Z", "+00:00")
                    )

                if last_seen_time.tzinfo is None:
                    last_seen_time = last_seen_time.replace(
                        tzinfo=timezone.utc
                    )

                elapsed = (
                    now - last_seen_time
                ).total_seconds()

            except (ValueError, TypeError):
                continue

            # Hide peers not seen for more than 24 hours
            if elapsed < 0 or elapsed > MAX_OFFLINE_SECONDS:
                continue

            # Calculate online/offline status
            status = (
                "Online"
                if elapsed <= 60
                else "Offline"
            )

            # Update status in MongoDB
            collection.update_one(
                {"_id": peer["_id"]},
                {"$set": {"status": status}}
            )

            # Get username
            owner_id = peer.get("owner_id")

            owner_name = user_names.get(
                owner_id,
                "Unknown peer"
            )

            # Get device name
            device_name = peer.get("peer_name")

            if device_name and device_name.lower() != owner_name.lower():
                display_name = f"{owner_name} ({device_name})"
            else:
                display_name = f"{owner_name} ({peer_id[:8]})"

            public_peers.append({
                "id": peer_id,
                "peer_name": display_name,
                "response_time_ms": peer.get(
                    "response_time_ms", 0
                ),
                "upload_speed_mbps": peer.get(
                    "upload_speed_mbps", 0
                ),
                "availability": peer.get(
                    "availability", 0
                ),
                "active_transfers": peer.get(
                    "active_transfers", 0
                ),
                "status": status,
                "last_seen": last_seen,
                "discoverable": peer.get(
                    "discoverable", True
                )
            })

        return public_peers

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve peers."
        )
# ==========================================
# ADMIN: DELETE / DISABLE A PEER
# ==========================================

@app.delete("/peers/{peer_id}")
async def delete_peer(
    peer_id: str,
    admin: dict = Depends(require_admin)
):
    collection = get_peers_collection()

    try:
        peer = collection.find_one({
            "_id": peer_id
        })

        if not peer:
            raise HTTPException(
                status_code=404,
                detail="Peer not found."
            )

        # Disable the peer instead of permanently deleting
        # its database record and associated history.
        collection.update_one(
            {"_id": peer_id},
            {
                "$set": {
                    "admin_disabled": True,
                    "discoverable": False,
                    "status": "Offline"
                }
            }
        )

        # Disconnect its active signaling connection, if any.
        websocket = signaling_manager.connections.pop(
            peer_id, None
        )

        if websocket:
            try:
                await websocket.close(
                    code=1008,
                    reason="Peer disabled by administrator."
                )
            except Exception:
                pass

        return {
            "message": "Peer removed from the network successfully.",
            "peer_id": peer_id
        }

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not remove peer."
        )
# ==========================================
# GET ONLINE PEER RANKINGS
# ==========================================

@app.get("/peers/ranking")
def get_ranking(
    current_user: dict = Depends(get_current_user)
):
    collection = get_peers_collection()
    now = datetime.now(timezone.utc)

    try:
        peers = list(
            collection.find({
                "discoverable": {"$ne": False}
            })
        )

        # Get usernames from MongoDB
        users = list(
            get_users_collection().find(
                {},
                {
                    "_id": 0,
                    "id": 1,
                    "name": 1
                }
            )
        )

        user_names = {
            user["id"]: user["name"]
            for user in users
            if user.get("id") and user.get("name")
        }

        ranked = []

        for peer in peers:

            peer_id = peer.get("id") or str(
                peer.get("_id", "")
            )

            last_seen = peer.get("last_seen")

            if not peer_id or not last_seen:
                continue

            try:
                if isinstance(last_seen, datetime):
                    last_seen_time = last_seen
                else:
                    last_seen_time = datetime.fromisoformat(
                        str(last_seen).replace("Z", "+00:00")
                    )

                if last_seen_time.tzinfo is None:
                    last_seen_time = last_seen_time.replace(
                        tzinfo=timezone.utc
                    )

            except (ValueError, TypeError):
                continue

            elapsed = (
                now - last_seen_time
            ).total_seconds()

            if elapsed < 0 or elapsed > 60:
                collection.update_one(
                    {"_id": peer["_id"]},
                    {"$set": {"status": "Offline"}}
                )
                continue

            peer["id"] = peer_id

            scores = calculate_peer_score(peer)

            # Get account username
            display_name = user_names.get(
                peer.get("owner_id"),
                peer.get("peer_name", "Unknown peer")
            )

            ranked.append({
                "id": peer_id,
                "peer_name": display_name,
                "status": "Online",
                "response_time_ms": peer.get(
                    "response_time_ms", 0
                ),
                "upload_speed_mbps": peer.get(
                    "upload_speed_mbps", 0
                ),
                "availability": peer.get(
                    "availability", 0
                ),
                "active_transfers": peer.get(
                    "active_transfers", 0
                ),
                "score": scores["final_score"],
                "performance": scores,
                "last_seen": last_seen_time.isoformat()
            })

        ranked.sort(
            key=lambda peer: peer["score"],
            reverse=True
        )

        for index, peer in enumerate(ranked):
            peer["rank"] = index + 1

        return ranked

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve peer rankings."
        )

# ==========================================
# UPLOAD FILE
# ==========================================


@app.post("/files/upload")
async def upload_file(
    file: UploadFile = File(...),
    peer_id: str = Form(default=""),
    current_user: dict = Depends(get_current_user)
):
    files_collection = get_files_collection()

    file_id = str(uuid4())

    # Safe filename
    original_name = (
        file.filename or "uploaded_file"
    ).replace("\\", "/")

    original_name = Path(original_name).name

    extension = Path(original_name).suffix
    stored_filename = f"{file_id}{extension}"
    file_path = UPLOAD_DIR / stored_filename

    sha256_hash = hashlib.sha256()
    file_size = 0

    try:
        # Save file and calculate hash
        with open(file_path, "wb") as destination:
            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                destination.write(chunk)
                sha256_hash.update(chunk)
                file_size += len(chunk)

        file_data = {
            "id": file_id,
            "owner_id": current_user["id"],
            "filename": original_name,
            "stored_filename": stored_filename,
            "peer_id": peer_id,
            "content_type": (
                file.content_type
                or "application/octet-stream"
            ),
            "size_bytes": file_size,
            "sha256": sha256_hash.hexdigest(),
            "uploaded_at": datetime.now(
                timezone.utc
            ).isoformat()
        }

        files_collection.insert_one({
            "_id": file_id,
            **file_data
        })

        return {
            "message": "File uploaded successfully",
            "file": {
                key: value
                for key, value in file_data.items()
                if key != "stored_filename"
            }
        }

    except PyMongoError:
        if file_path.exists():
            file_path.unlink()

        raise HTTPException(
            status_code=500,
            detail="Could not save file metadata to MongoDB."
        )

    except OSError:
        if file_path.exists():
            file_path.unlink()

        raise HTTPException(
            status_code=500,
            detail="Could not save the uploaded file."
        )

    finally:
        await file.close()


# ==========================================
# LIST UPLOADED FILES
# ==========================================


@app.get("/files")
def get_files(
    current_user: dict = Depends(get_current_user)
):
    collection = get_files_collection()

    try:
        return list(
            collection.find(
                {"owner_id": current_user["id"]},
                {
                    "_id": 0,
                    "stored_filename": 0
                }
            )
        )

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve files."
        )



# ==========================================
# DOWNLOAD FILE
# ==========================================


@app.get("/files/{file_id}/download")
def download_file(
    file_id: str,
    current_user: dict = Depends(get_current_user)
):
    collection = get_files_collection()

    try:
        file_data = collection.find_one({
            "_id": file_id,
            "owner_id": current_user["id"]
        })

        if not file_data:
            raise HTTPException(
                status_code=404,
                detail="File not found."
            )

        file_path = (
            UPLOAD_DIR
            / file_data["stored_filename"]
        )

        if not file_path.is_file():
            raise HTTPException(
                status_code=404,
                detail="File is missing from server storage."
            )

        return FileResponse(
            path=str(file_path),
            filename=file_data["filename"],
            media_type=file_data.get(
                "content_type",
                "application/octet-stream"
            )
        )

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve file information."
        )

# ==========================================
# VERIFY FILE INTEGRITY USING SHA-256
# ==========================================


@app.get("/files/{file_id}/verify")
def verify_file(
    file_id: str,
    current_user: dict = Depends(get_current_user)
):
    collection = get_files_collection()

    try:
        file_data = collection.find_one({
            "_id": file_id,
            "owner_id": current_user["id"]
        })

        if not file_data:
            raise HTTPException(
                status_code=404,
                detail="File not found."
            )

        file_path = (
            UPLOAD_DIR
            / file_data["stored_filename"]
        )

        if not file_path.is_file():
            raise HTTPException(
                status_code=404,
                detail="File is missing from server storage."
            )

        sha256_hash = hashlib.sha256()

        with open(file_path, "rb") as uploaded_file:
            for chunk in iter(
                lambda: uploaded_file.read(1024 * 1024),
                b""
            ):
                sha256_hash.update(chunk)

        current_hash = sha256_hash.hexdigest()
        original_hash = file_data["sha256"]

        is_valid = current_hash == original_hash

        return {
            "file_id": file_id,
            "filename": file_data["filename"],
            "integrity": (
                "Verified" if is_valid else "Failed"
            ),
            "is_valid": is_valid,
            "original_sha256": original_hash,
            "current_sha256": current_hash
        }

    except PyMongoError:
        raise HTTPException(
            status_code=500,
            detail="Could not verify file information."
        )
