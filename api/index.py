"""Vercel Python serverless entry point for the Vouch web app.

The Discord gateway bot cannot run on Vercel. Run it on the owner's server
with `python vouch/bot/bot.py` (or `python -m vouch.bot.bot`).
"""
from vouch.web.app import create_app

app = create_app()
