import os
from flask import Flask, render_template, request, redirect, url_for, session
from dotenv import load_dotenv
from werkzeug.security import check_password_hash
from db import execute_query

app = Flask(__name__)
load_dotenv()

app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY")

@app.route("/")
def index():
        if "user_id" not in session:
            return redirect("/login")
        return render_template("index.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Extract username and password from submitted login form
        username = request.form["username"]
        password = request.form["password"]

        sql = """
        SELECT users.userID, users.username, users.passwordHash, roles.roleName
        FROM users
        INNER JOIN roles on users.roleID = roles.roleID
        WHERE users.username = %s
        AND users.accountStatus = 'Active'
        """
        # Retrieve the user and their role.
        user = execute_query(sql, (username), fetch="one")

        # Verify submitted password
        if user:
            if check_password_hash(user["passwordHash"], password):
                # Clear any existing sessions
                session.clear()

                # Store authenticated user details
                session["user_id"] = user["userID"]
                session["username"] = user["username"]
                session["role"] = user["roleName"]

                return redirect("/")
            else:
                print("Incorrect password")
        else:
            print("Some DB error or user doesn't exist")

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)