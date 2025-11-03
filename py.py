# vuln_flask_app.py
# Demonstrates multiple insecure patterns: raw SQL via string formatting,
# shell command execution with user input, and untrusted pickle deserialization.

from flask import Flask, request, jsonify, send_file
import sqlite3
import os
import base64
import pickle

app = Flask(__name__)
DB_PATH = 'app.db'

def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn

# Initialize DB (for demo)
def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)')
    conn.commit()
    conn.close()

@app.route('/search')
def search():
    # Vulnerable SQL: string interpolation
    q = request.args.get('q', '')
    conn = get_db()
    cur = conn.cursor()
    # BAD: direct interpolation
    sql = "SELECT id, username FROM users WHERE username LIKE '%{}%'".format(q)
    cur.execute(sql)
    rows = cur.fetchall()
    return jsonify(rows)

@app.route('/run')
def run_cmd():
    # Vulnerable to command injection: passing user input to shell
    filename = request.args.get('file', '')
    # naive: calls a shell command that includes the filename
    os.system("ls -l " + filename)  # attacker can inject `; rm -rf /` or similar (do not exploit)
    return "Executed"

@app.route('/backup', methods=['POST'])
def backup():
    # Insecure: accepting pickled backup from client and unpickling it
    data = request.form.get('data', '')
    try:
        blob = base64.b64decode(data)
        state = pickle.loads(blob)  # dangerous: executing arbitrary constructor/logic possible
        # do something with state
        return jsonify({"status": "restored", "type": str(type(state))})
    except Exception as e:
        return jsonify({"error": "bad data"}), 400

if __name__ == '__main__':
    init_db()
    app.run(debug=True)
