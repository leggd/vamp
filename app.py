import os
from flask import Flask, render_template, request, redirect, session
from dotenv import load_dotenv
from werkzeug.security import check_password_hash
from db import execute_query

load_dotenv()
app = Flask(__name__)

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


# Display all registered assets.
@app.route("/assets")
def assets():

    # Require an authenticated session.
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve assets from MariaDB.
    sql = """
        SELECT *
        FROM assets
        ORDER BY assetID DESC
    """

    assets = execute_query(sql, fetch="all")

    # Display the asset listing.
    return render_template("assets.html", assets=assets)


# Add a new asset.
@app.route("/assets/add", methods=["GET", "POST"])
def add_asset():

    # Require an authenticated session.
    if "user_id" not in session:
        return redirect("/login")

    # Process the submitted form.
    if request.method == "POST":

        assetName = request.form["assetName"]
        assetType = request.form["assetType"]
        ipAddress = request.form["ipAddress"]
        description = request.form["description"]
        criticality = request.form["criticality"]
        networkExposure = request.form["networkExposure"]

        # Insert the new asset into MariaDB.
        sql = """
            INSERT INTO assets (
                assetName,
                assetType,
                ipAddress,
                description,
                criticality,
                networkExposure
            )
            VALUES (%s, %s, %s, %s, %s, %s)
        """

        params = (
            assetName,
            assetType,
            ipAddress,
            description,
            criticality,
            networkExposure
        )

        execute_query(sql, params)

        return redirect("/assets")

    return render_template("addasset.html")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)