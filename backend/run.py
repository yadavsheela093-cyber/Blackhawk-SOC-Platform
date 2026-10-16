#!/usr/bin/env python3
"""BLACKHAWK SOC - startup wrapper"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from main import init_db, app
import uvicorn

if __name__ == "__main__":
    init_db()
    print("BLACKHAWK backend running at http://127.0.0.1:8000")
    print("Database initialized")
    print("CORS enabled")
    print("Ready")
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
