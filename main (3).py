
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
BASE=Path(__file__).resolve().parent
app=FastAPI(title="TRACKIFY Attack Simulation")
app.mount("/static",StaticFiles(directory=BASE/"static"),name="static")
@app.get("/")
def index(): return FileResponse(BASE/"static"/"index.html")
