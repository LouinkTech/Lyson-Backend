from fastapi import FastAPI, APIRouter, HTTPException, Depends, Header
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, EmailStr
from typing import List, Optional
import uuid
import httpx
import bcrypt
from datetime import datetime, timezone, timedelta

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Create the main app
app = FastAPI(title="Nail Salon Appointment Manager")

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ==================== MODELS ====================

# Auth Models
class UserCreate(BaseModel):
    email: EmailStr
    password: str
    name: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class GoogleCallback(BaseModel):
    session_id: str

class User(BaseModel):
    user_id: str
    email: str
    name: str
    picture: Optional[str] = None
    business_name: Optional[str] = None
    phone: Optional[str] = None
    created_at: datetime

class UserUpdate(BaseModel):
    name: Optional[str] = None
    business_name: Optional[str] = None
    phone: Optional[str] = None

# Client Models
class ClientCreate(BaseModel):
    first_name: str
    last_name: str
    date_of_birth: Optional[str] = None
    location: Optional[str] = None
    phone: str
    email: Optional[str] = None
    instagram: Optional[str] = None
    facebook: Optional[str] = None
    tiktok: Optional[str] = None
    notes: Optional[str] = None

class ClientUpdate(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    date_of_birth: Optional[str] = None
    location: Optional[str] = None
    phone: Optional[str] = None
    email: Optional[str] = None
    instagram: Optional[str] = None
    facebook: Optional[str] = None
    tiktok: Optional[str] = None
    notes: Optional[str] = None

class Client(BaseModel):
    client_id: str
    user_id: str
    first_name: str
    last_name: str
    date_of_birth: Optional[str] = None
    location: Optional[str] = None
    phone: str
    email: Optional[str] = None
    instagram: Optional[str] = None
    facebook: Optional[str] = None
    tiktok: Optional[str] = None
    notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime

# Service Models
class ServiceCreate(BaseModel):
    name: str
    description: Optional[str] = None
    duration_minutes: int
    price: float
    color: str
    is_active: bool = True

class ServiceUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    duration_minutes: Optional[int] = None
    price: Optional[float] = None
    color: Optional[str] = None
    is_active: Optional[bool] = None

class Service(BaseModel):
    service_id: str
    user_id: str
    name: str
    description: Optional[str] = None
    duration_minutes: int
    price: float
    color: str
    is_active: bool
    created_at: datetime

# Appointment Models
class AppointmentCreate(BaseModel):
    client_id: str
    service_id: str
    date: str
    start_time: str
    end_time: str
    status: str = "scheduled"
    notes: Optional[str] = None

class AppointmentUpdate(BaseModel):
    client_id: Optional[str] = None
    service_id: Optional[str] = None
    date: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    status: Optional[str] = None
    notes: Optional[str] = None

class Appointment(BaseModel):
    appointment_id: str
    user_id: str
    client_id: str
    service_id: str
    date: str
    start_time: str
    end_time: str
    status: str
    notes: Optional[str] = None
    reminder_sent: bool
    created_at: datetime
    updated_at: datetime

# Notification Models
class Notification(BaseModel):
    notification_id: str
    user_id: str
    appointment_id: Optional[str] = None
    title: str
    body: str
    type: str
    is_read: bool
    created_at: datetime

# ==================== AUTH HELPERS ====================

async def get_current_user(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    token = authorization.replace("Bearer ", "")
    
    # Find session
    session = await db.user_sessions.find_one(
        {"session_token": token},
        {"_id": 0}
    )
    
    if not session:
        raise HTTPException(status_code=401, detail="Invalid session")
    
    # Check expiry
    expires_at = session.get("expires_at")
    if isinstance(expires_at, str):
        expires_at = datetime.fromisoformat(expires_at)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Session expired")
    
    # Get user
    user = await db.users.find_one(
        {"user_id": session["user_id"]},
        {"_id": 0}
    )
    
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    
    return user

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())

def generate_session_token() -> str:
    return f"session_{uuid.uuid4().hex}"

# ==================== AUTH ROUTES ====================

@api_router.post("/auth/register")
async def register(user_data: UserCreate):
    # Check if user exists
    existing = await db.users.find_one({"email": user_data.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    user_id = f"user_{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc)
    
    # Create user
    user_doc = {
        "user_id": user_id,
        "email": user_data.email,
        "name": user_data.name,
        "password_hash": hash_password(user_data.password),
        "picture": None,
        "business_name": None,
        "phone": None,
        "created_at": now
    }
    await db.users.insert_one(user_doc)
    
    # Create session
    session_token = generate_session_token()
    session_doc = {
        "user_id": user_id,
        "session_token": session_token,
        "expires_at": now + timedelta(days=7),
        "created_at": now
    }
    await db.user_sessions.insert_one(session_doc)
    
    # Create default services
    await create_default_services(user_id)
    
    return {
        "session_token": session_token,
        "user": {
            "user_id": user_id,
            "email": user_data.email,
            "name": user_data.name,
            "picture": None,
            "business_name": None,
            "phone": None,
            "created_at": now.isoformat()
        }
    }

@api_router.post("/auth/login")
async def login(credentials: UserLogin):
    user = await db.users.find_one({"email": credentials.email}, {"_id": 0})
    
    if not user or not verify_password(credentials.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    now = datetime.now(timezone.utc)
    session_token = generate_session_token()
    
    session_doc = {
        "user_id": user["user_id"],
        "session_token": session_token,
        "expires_at": now + timedelta(days=7),
        "created_at": now
    }
    await db.user_sessions.insert_one(session_doc)
    
    return {
        "session_token": session_token,
        "user": {
            "user_id": user["user_id"],
            "email": user["email"],
            "name": user["name"],
            "picture": user.get("picture"),
            "business_name": user.get("business_name"),
            "phone": user.get("phone"),
            "created_at": user["created_at"].isoformat() if isinstance(user["created_at"], datetime) else user["created_at"]
        }
    }

@api_router.post("/auth/google/callback")
async def google_callback(data: GoogleCallback):
    # Exchange session_id with Emergent Auth
    async with httpx.AsyncClient() as client_http:
        response = await client_http.get(
            "https://demobackend.emergentagent.com/auth/v1/env/oauth/session-data",
            headers={"X-Session-ID": data.session_id}
        )
    
    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid session ID")
    
    auth_data = response.json()
    email = auth_data["email"]
    name = auth_data["name"]
    picture = auth_data.get("picture")
    emergent_session_token = auth_data["session_token"]
    
    now = datetime.now(timezone.utc)
    
    # Check if user exists
    existing_user = await db.users.find_one({"email": email}, {"_id": 0})
    
    if existing_user:
        user_id = existing_user["user_id"]
        # Update user info
        await db.users.update_one(
            {"user_id": user_id},
            {"$set": {"name": name, "picture": picture}}
        )
    else:
        # Create new user
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        user_doc = {
            "user_id": user_id,
            "email": email,
            "name": name,
            "picture": picture,
            "business_name": None,
            "phone": None,
            "created_at": now
        }
        await db.users.insert_one(user_doc)
        
        # Create default services for new user
        await create_default_services(user_id)
    
    # Create session
    session_token = generate_session_token()
    session_doc = {
        "user_id": user_id,
        "session_token": session_token,
        "emergent_session_token": emergent_session_token,
        "expires_at": now + timedelta(days=7),
        "created_at": now
    }
    await db.user_sessions.insert_one(session_doc)
    
    user = await db.users.find_one({"user_id": user_id}, {"_id": 0})
    
    return {
        "session_token": session_token,
        "user": {
            "user_id": user["user_id"],
            "email": user["email"],
            "name": user["name"],
            "picture": user.get("picture"),
            "business_name": user.get("business_name"),
            "phone": user.get("phone"),
            "created_at": user["created_at"].isoformat() if isinstance(user["created_at"], datetime) else user["created_at"]
        }
    }

@api_router.get("/auth/me")
async def get_me(user: dict = Depends(get_current_user)):
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "name": user["name"],
        "picture": user.get("picture"),
        "business_name": user.get("business_name"),
        "phone": user.get("phone"),
        "created_at": user["created_at"].isoformat() if isinstance(user["created_at"], datetime) else user["created_at"]
    }

@api_router.put("/auth/me")
async def update_me(update_data: UserUpdate, user: dict = Depends(get_current_user)):
    update_dict = {k: v for k, v in update_data.dict().items() if v is not None}
    if update_dict:
        await db.users.update_one(
            {"user_id": user["user_id"]},
            {"$set": update_dict}
        )
    
    updated_user = await db.users.find_one({"user_id": user["user_id"]}, {"_id": 0})
    return {
        "user_id": updated_user["user_id"],
        "email": updated_user["email"],
        "name": updated_user["name"],
        "picture": updated_user.get("picture"),
        "business_name": updated_user.get("business_name"),
        "phone": updated_user.get("phone"),
        "created_at": updated_user["created_at"].isoformat() if isinstance(updated_user["created_at"], datetime) else updated_user["created_at"]
    }

@api_router.post("/auth/logout")
async def logout(user: dict = Depends(get_current_user)):
    await db.user_sessions.delete_many({"user_id": user["user_id"]})
    return {"message": "Logged out successfully"}

# ==================== DEFAULT SERVICES ====================

async def create_default_services(user_id: str):
    now = datetime.now(timezone.utc)
    default_services = [
        {"name": "Manucure classique", "description": "Manucure simple avec vernis", "duration_minutes": 30, "price": 25.0, "color": "#EC4899"},
        {"name": "Manucure gel", "description": "Manucure avec gel UV", "duration_minutes": 45, "price": 35.0, "color": "#F43F5E"},
        {"name": "Semi-permanent", "description": "Vernis semi-permanent", "duration_minutes": 45, "price": 30.0, "color": "#8B5CF6"},
        {"name": "Pose complète gel", "description": "Pose d'ongles en gel", "duration_minutes": 90, "price": 55.0, "color": "#3B82F6"},
        {"name": "Remplissage gel", "description": "Remplissage ongles gel", "duration_minutes": 60, "price": 40.0, "color": "#06B6D4"},
        {"name": "Nail art", "description": "Décoration artistique", "duration_minutes": 30, "price": 15.0, "color": "#F59E0B"},
        {"name": "Pédicure", "description": "Soin des pieds complet", "duration_minutes": 45, "price": 35.0, "color": "#10B981"},
        {"name": "Dépose", "description": "Dépose d'ongles", "duration_minutes": 30, "price": 15.0, "color": "#6B7280"},
    ]
    
    for service in default_services:
        service_doc = {
            "service_id": f"svc_{uuid.uuid4().hex[:12]}",
            "user_id": user_id,
            "name": service["name"],
            "description": service["description"],
            "duration_minutes": service["duration_minutes"],
            "price": service["price"],
            "color": service["color"],
            "is_active": True,
            "created_at": now
        }
        await db.services.insert_one(service_doc)

# ==================== CLIENT ROUTES ====================

@api_router.get("/clients", response_model=List[Client])
async def get_clients(user: dict = Depends(get_current_user)):
    clients = await db.clients.find(
        {"user_id": user["user_id"]},
        {"_id": 0}
    ).sort("last_name", 1).to_list(1000)
    return clients

@api_router.post("/clients", response_model=Client)
async def create_client(client_data: ClientCreate, user: dict = Depends(get_current_user)):
    now = datetime.now(timezone.utc)
    client_doc = {
        "client_id": f"cli_{uuid.uuid4().hex[:12]}",
        "user_id": user["user_id"],
        **client_data.dict(),
        "created_at": now,
        "updated_at": now
    }
    await db.clients.insert_one(client_doc)
    
    return await db.clients.find_one({"client_id": client_doc["client_id"]}, {"_id": 0})

@api_router.get("/clients/{client_id}", response_model=Client)
async def get_client(client_id: str, user: dict = Depends(get_current_user)):
    client = await db.clients.find_one(
        {"client_id": client_id, "user_id": user["user_id"]},
        {"_id": 0}
    )
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")
    return client

@api_router.put("/clients/{client_id}", response_model=Client)
async def update_client(client_id: str, client_data: ClientUpdate, user: dict = Depends(get_current_user)):
    update_dict = {k: v for k, v in client_data.dict().items() if v is not None}
    update_dict["updated_at"] = datetime.now(timezone.utc)
    
    result = await db.clients.update_one(
        {"client_id": client_id, "user_id": user["user_id"]},
        {"$set": update_dict}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Client not found")
    
    return await db.clients.find_one({"client_id": client_id}, {"_id": 0})

@api_router.delete("/clients/{client_id}")
async def delete_client(client_id: str, user: dict = Depends(get_current_user)):
    result = await db.clients.delete_one(
        {"client_id": client_id, "user_id": user["user_id"]}
    )
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Client not found")
    
    # Also delete related appointments
    await db.appointments.delete_many({"client_id": client_id})
    
    return {"message": "Client deleted"}

# ==================== SERVICE ROUTES ====================

@api_router.get("/services", response_model=List[Service])
async def get_services(user: dict = Depends(get_current_user)):
    services = await db.services.find(
        {"user_id": user["user_id"]},
        {"_id": 0}
    ).sort("name", 1).to_list(1000)
    return services

@api_router.post("/services", response_model=Service)
async def create_service(service_data: ServiceCreate, user: dict = Depends(get_current_user)):
    now = datetime.now(timezone.utc)
    service_doc = {
        "service_id": f"svc_{uuid.uuid4().hex[:12]}",
        "user_id": user["user_id"],
        **service_data.dict(),
        "created_at": now
    }
    await db.services.insert_one(service_doc)
    
    return await db.services.find_one({"service_id": service_doc["service_id"]}, {"_id": 0})

@api_router.get("/services/{service_id}", response_model=Service)
async def get_service(service_id: str, user: dict = Depends(get_current_user)):
    service = await db.services.find_one(
        {"service_id": service_id, "user_id": user["user_id"]},
        {"_id": 0}
    )
    if not service:
        raise HTTPException(status_code=404, detail="Service not found")
    return service

@api_router.put("/services/{service_id}", response_model=Service)
async def update_service(service_id: str, service_data: ServiceUpdate, user: dict = Depends(get_current_user)):
    update_dict = {k: v for k, v in service_data.dict().items() if v is not None}
    
    result = await db.services.update_one(
        {"service_id": service_id, "user_id": user["user_id"]},
        {"$set": update_dict}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Service not found")
    
    return await db.services.find_one({"service_id": service_id}, {"_id": 0})

@api_router.delete("/services/{service_id}")
async def delete_service(service_id: str, user: dict = Depends(get_current_user)):
    result = await db.services.delete_one(
        {"service_id": service_id, "user_id": user["user_id"]}
    )
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Service not found")
    return {"message": "Service deleted"}

# ==================== APPOINTMENT ROUTES ====================

@api_router.get("/appointments")
async def get_appointments(user: dict = Depends(get_current_user)):
    appointments = await db.appointments.find(
        {"user_id": user["user_id"]},
        {"_id": 0}
    ).sort([("date", 1), ("start_time", 1)]).to_list(1000)
    
    # Enrich with client and service data
    for apt in appointments:
        client = await db.clients.find_one({"client_id": apt["client_id"]}, {"_id": 0})
        service = await db.services.find_one({"service_id": apt["service_id"]}, {"_id": 0})
        apt["client"] = client
        apt["service"] = service
    
    return appointments

@api_router.post("/appointments")
async def create_appointment(apt_data: AppointmentCreate, user: dict = Depends(get_current_user)):
    # Verify client exists
    client = await db.clients.find_one({"client_id": apt_data.client_id, "user_id": user["user_id"]})
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")
    
    # Verify service exists
    service = await db.services.find_one({"service_id": apt_data.service_id, "user_id": user["user_id"]})
    if not service:
        raise HTTPException(status_code=404, detail="Service not found")
    
    now = datetime.now(timezone.utc)
    apt_doc = {
        "appointment_id": f"apt_{uuid.uuid4().hex[:12]}",
        "user_id": user["user_id"],
        **apt_data.dict(),
        "reminder_sent": False,
        "created_at": now,
        "updated_at": now
    }
    await db.appointments.insert_one(apt_doc)
    
    # Create notification for the appointment
    await create_appointment_notification(user["user_id"], apt_doc["appointment_id"], client, service, apt_data.date, apt_data.start_time)
    
    apt = await db.appointments.find_one({"appointment_id": apt_doc["appointment_id"]}, {"_id": 0})
    apt["client"] = await db.clients.find_one({"client_id": apt["client_id"]}, {"_id": 0})
    apt["service"] = await db.services.find_one({"service_id": apt["service_id"]}, {"_id": 0})
    
    return apt

@api_router.get("/appointments/{appointment_id}")
async def get_appointment(appointment_id: str, user: dict = Depends(get_current_user)):
    apt = await db.appointments.find_one(
        {"appointment_id": appointment_id, "user_id": user["user_id"]},
        {"_id": 0}
    )
    if not apt:
        raise HTTPException(status_code=404, detail="Appointment not found")
    
    apt["client"] = await db.clients.find_one({"client_id": apt["client_id"]}, {"_id": 0})
    apt["service"] = await db.services.find_one({"service_id": apt["service_id"]}, {"_id": 0})
    
    return apt

@api_router.put("/appointments/{appointment_id}")
async def update_appointment(appointment_id: str, apt_data: AppointmentUpdate, user: dict = Depends(get_current_user)):
    update_dict = {k: v for k, v in apt_data.dict().items() if v is not None}
    update_dict["updated_at"] = datetime.now(timezone.utc)
    
    result = await db.appointments.update_one(
        {"appointment_id": appointment_id, "user_id": user["user_id"]},
        {"$set": update_dict}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Appointment not found")
    
    apt = await db.appointments.find_one({"appointment_id": appointment_id}, {"_id": 0})
    apt["client"] = await db.clients.find_one({"client_id": apt["client_id"]}, {"_id": 0})
    apt["service"] = await db.services.find_one({"service_id": apt["service_id"]}, {"_id": 0})
    
    return apt

@api_router.delete("/appointments/{appointment_id}")
async def delete_appointment(appointment_id: str, user: dict = Depends(get_current_user)):
    result = await db.appointments.delete_one(
        {"appointment_id": appointment_id, "user_id": user["user_id"]}
    )
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Appointment not found")
    
    # Delete related notifications
    await db.notifications.delete_many({"appointment_id": appointment_id})
    
    return {"message": "Appointment deleted"}

# ==================== NOTIFICATION ROUTES ====================

async def create_appointment_notification(user_id: str, appointment_id: str, client: dict, service: dict, date: str, time: str):
    now = datetime.now(timezone.utc)
    notification_doc = {
        "notification_id": f"notif_{uuid.uuid4().hex[:12]}",
        "user_id": user_id,
        "appointment_id": appointment_id,
        "title": "Nouveau rendez-vous",
        "body": f"RDV avec {client['first_name']} {client['last_name']} - {service['name']} le {date} à {time}",
        "type": "confirmation",
        "is_read": False,
        "created_at": now
    }
    await db.notifications.insert_one(notification_doc)

@api_router.get("/notifications", response_model=List[Notification])
async def get_notifications(user: dict = Depends(get_current_user)):
    notifications = await db.notifications.find(
        {"user_id": user["user_id"]},
        {"_id": 0}
    ).sort("created_at", -1).to_list(100)
    return notifications

@api_router.put("/notifications/{notification_id}/read")
async def mark_notification_read(notification_id: str, user: dict = Depends(get_current_user)):
    result = await db.notifications.update_one(
        {"notification_id": notification_id, "user_id": user["user_id"]},
        {"$set": {"is_read": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Notification not found")
    return {"message": "Notification marked as read"}

@api_router.delete("/notifications/{notification_id}")
async def delete_notification(notification_id: str, user: dict = Depends(get_current_user)):
    result = await db.notifications.delete_one(
        {"notification_id": notification_id, "user_id": user["user_id"]}
    )
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Notification not found")
    return {"message": "Notification deleted"}

# ==================== DASHBOARD ROUTES ====================

@api_router.get("/dashboard/stats")
async def get_dashboard_stats(user: dict = Depends(get_current_user)):
    from datetime import date as date_type
    
    today = date_type.today().isoformat()
    
    # Today's appointments
    today_appointments = await db.appointments.count_documents({
        "user_id": user["user_id"],
        "date": today,
        "status": {"$nin": ["cancelled"]}
    })
    
    # Total clients
    total_clients = await db.clients.count_documents({"user_id": user["user_id"]})
    
    # This week appointments
    from datetime import timedelta
    week_start = (date_type.today() - timedelta(days=date_type.today().weekday())).isoformat()
    week_end = (date_type.today() + timedelta(days=6-date_type.today().weekday())).isoformat()
    
    week_appointments = await db.appointments.count_documents({
        "user_id": user["user_id"],
        "date": {"$gte": week_start, "$lte": week_end},
        "status": {"$nin": ["cancelled"]}
    })
    
    # Unread notifications
    unread_notifications = await db.notifications.count_documents({
        "user_id": user["user_id"],
        "is_read": False
    })
    
    return {
        "today_appointments": today_appointments,
        "total_clients": total_clients,
        "week_appointments": week_appointments,
        "unread_notifications": unread_notifications
    }

# ==================== MAIN APP SETUP ====================

@api_router.get("/")
async def root():
    return {"message": "Nail Salon Appointment Manager API"}

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
