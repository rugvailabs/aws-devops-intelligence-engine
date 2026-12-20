import os
import psycopg
from fastapi import FastAPI, HTTPException
app=FastAPI()
@app.get("/health")
def health():
    try:
        with psycopg.connect(os.environ["DATABASE_URL"],connect_timeout=3) as conn:
            conn.execute("SELECT 1")
        return {"status":"ok"}
    except Exception:
        raise HTTPException(status_code=503,detail="Database unavailable")
