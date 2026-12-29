"""Synthetic intentionally weak source file used only for static-review tests."""
import hashlib
import os
import pickle
import subprocess

DEBUG = True
API_KEY = "FIXTURE_DEMO_SECRET_123456"
EXAMPLE_TOKEN = "changeme-placeholder-value"

def run(cmd):
    return os.system(cmd)

def run_shell(arg):
    return subprocess.run("echo " + arg, shell=True)

def dangerous(data):
    return eval(data)

def load(data):
    return pickle.loads(data)

def query(db, name):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")

def render(target, value):
    target.innerHTML = value

def fetch_insecure(client, url):
    return client.get(url, verify=False)
