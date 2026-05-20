from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, Text
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()

class Victim(Base):
    __tablename__ = "victims"
    id = Column(Integer, primary_key=True)
    login = Column(String, nullable=False)
    password = Column(String, nullable=False)
    ip = Column(String)
    user_agent = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    steam_id = Column(String)
    inventory_value = Column(Float, default=0.0)
    session_cookie = Column(Text)
    guard_code = Column(String)
    guard_type = Column(String)
    password_valid = Column(Boolean, default=False)
    status = Column(String, default="new")

class Bot(Base):
    __tablename__ = "bots"
    id = Column(Integer, primary_key=True)
    username = Column(String, nullable=False)
    password = Column(String, nullable=False, default="")
    api_key = Column(String)
    steam_id = Column(String)
    session_cookie = Column(Text)
    trade_token = Column(String)
    identity_secret = Column(String)
    shared_secret = Column(String)
    device_id = Column(String)
    is_active = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class TradeLog(Base):
    __tablename__ = "trades"
    id = Column(Integer, primary_key=True)
    bot_id = Column(Integer)
    victim_id = Column(Integer)
    partner_steam_id = Column(String)
    items_json = Column(Text, default="[]")
    message = Column(String, default="")
    status = Column(String, default="pending")
    created_at = Column(DateTime, default=datetime.utcnow)