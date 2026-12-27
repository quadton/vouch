"""Start the Vouch web app locally:  python run_web.py

Reads configuration from environment variables (see .env.example).
"""
from __future__ import annotations

import logging
import os

import uvicorn

from vouch.web.app import create_app

app = create_app()

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
