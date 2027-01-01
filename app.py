import os
from flask import Flask, render_template, request, redirect, session
from dotenv import load_dotenv
from werkzeug.security import check_password_hash
from db import execute_query
from gvm_service import start_gvm_scan, get_gvm_task_status
from scan_service import store_gvm_findings, process_scan_findings
from nvd_service import nvd_vulnerability_dates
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

# Display all registered assets
@app.route("/assets")
def assets():
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve assets from MariaDB
    sql = """
        SELECT *
        FROM assets
        ORDER BY assetID DESC
    """

    assets = execute_query(sql, fetch="all")

    # Display the asset listing
    return render_template("assets.html", assets=assets)

# Add a new asset
@app.route("/assets/add", methods=["GET", "POST"])
def add_asset():
    if "user_id" not in session:
        return redirect("/login")

    # Process the submitted form
    if request.method == "POST":

        assetName = request.form["assetName"]
        assetType = request.form["assetType"]
        ipAddress = request.form["ipAddress"]
        description = request.form["description"]
        criticality = request.form["criticality"]
        networkExposure = request.form["networkExposure"]

        # Insert the new asset into MariaDB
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

# Display all registered scans, refresh their statuses and store findings if completed
@app.route("/scans")
def scans():
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve all scans and their associated asset names
    sql = """
        SELECT
        scans.*,
        assets.assetName
        FROM scans
        INNER JOIN assets ON scans.assetID = assets.assetID
        ORDER BY scans.scanID DESC
    """
    scans = execute_query(sql, fetch="all")

    # Store live progress percentages for each scan
    progress = {}

    # Check the status of pending and running scans
    for scan in scans:
        if scan["scanStatus"] in ("RUNNING", "PENDING") and scan["gvmTaskID"]:
            try:
                # Retrieve the latest status and progress from GVM
                gvm_status, percentage = get_gvm_task_status(scan["gvmTaskID"])
                # Convert GVM statuses into VAMP database statuses
                status_mapping = {
                    "Running": "RUNNING",
                    "Queued": "PENDING",
                    "Requested": "PENDING",
                    "Done": "COMPLETED",
                    "Stopped": "CANCELLED",
                    "Interrupted": "FAILED"
                }
                new_status = status_mapping.get(gvm_status)
                # Only update the database if the status has changed
                if new_status and new_status != scan["scanStatus"]:
                    sql = """
                        UPDATE scans
                        SET scanStatus = %s
                        WHERE scanID = %s
                    """
                    execute_query(sql, (new_status, scan["scanID"]))

                    # Update the local scan status var
                    scan["scanStatus"] = new_status

                # Set the completion timestamp for finished scans
                if new_status in ("COMPLETED", "FAILED", "CANCELLED"):
                    sql = """
                        UPDATE scans
                        SET completedAt = NOW()
                        WHERE scanID = %s
                        AND completedAt IS NULL
                    """
                    execute_query(sql, (scan["scanID"],))

                # Pass the current progress to the template
                progress[scan["scanID"]] = percentage

            except Exception as error:
                print(f"Could not refresh scan {scan['scanID']}: {error}")
                progress[scan["scanID"]] = None

        elif scan["scanStatus"] == "COMPLETED":
            # Completed scans always display 100% progress
            progress[scan["scanID"]] = 100

        else:
            # No progress available for other scan statuses
            progress[scan["scanID"]] = None

        # Store findings if the scan has completed
        if (
            scan["scanStatus"] == "COMPLETED"
            and scan["findingsStored"] == 0
            and scan["gvmReportID"]):
            try:
                # Retrieve and store the GVM report findings
                store_gvm_findings(scan["scanID"], scan["gvmReportID"])

                # Process stored findings and associate vulnerabilities with assets.
                process_scan_findings(scan["scanID"])

                # Obtain earliest CVE published date from NVD API for vulnerabilities with CVE(s)
                # Can take a while due to API rate limiting (50 per rolling 30 seconds, thread later)
                nvd_vulnerability_dates()
                
                # Mark findings as stored after successful processing
                sql = """
                    UPDATE scans
                    SET findingsStored = 1
                    WHERE scanID = %s
                """
                execute_query(sql, (scan["scanID"]))

            except Exception as error:
                print(f"Could not store findings for scan {scan['scanID']}: {error}")

    # Display the scan listing with updated statuses and progress
    return render_template("scans.html", scans=scans, progress=progress)

# Display the start scan form
@app.route("/scans/new", methods=["GET"])
def start_scan():
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve active assets for the selection dropdown
    sql = """
        SELECT assetID, assetName, ipAddress
        FROM assets
        WHERE assetStatus = 'ACTIVE'
        ORDER BY assetName ASC
    """

    assets = execute_query(sql, fetch="all")

    # Display the start scan form
    return render_template("start_scan.html", assets=assets)

# Process a new scan request
@app.route("/scans/new", methods=["POST"])
def create_scan():
    if "user_id" not in session:
        return redirect("/login")

    # Extract submitted form values
    assetID = request.form["assetID"]
    scanType = request.form["scanType"]

    # Retrieve the selected active asset
    sql = """
        SELECT *
        FROM assets
        WHERE assetID = %s
        AND assetStatus = 'ACTIVE'
    """

    asset = execute_query(sql, (assetID), fetch="one")

    # Check that the selected asset exists
    if not asset:
        return redirect("/scans/new")

    # Create the scan record in the database
    sql = """
        INSERT INTO scans (
            assetID,
            initiatedBy,
            scanType,
            scanStatus
        )
        VALUES (%s, %s, %s, 'PENDING')
    """

    params = (
        assetID,
        session["user_id"],
        scanType)

    scanID = execute_query(sql, params)

    # Start the GVM scan
    try:
        task_id, report_id = start_gvm_scan(asset["ipAddress"])

        # Update the scan with its GVM identifiers
        sql = """
            UPDATE scans
            SET
            gvmTaskID = %s,
            gvmReportID = %s,
            scanStatus = 'RUNNING',
            startedAt = NOW()
            WHERE scanID = %s
        """

        params = (
            task_id,
            report_id,
            scanID)

        execute_query(sql, params)

    except Exception as error:
        # Mark the scan as failed if GVM cannot start it
        sql = """
            UPDATE scans
            SET
            scanStatus = 'FAILED',
            completedAt = NOW()
            WHERE scanID = %s
        """

        execute_query(sql, (scanID))

        print(f"GVM scan failed: {error}")

    return redirect("/scans")

# Display findings associated with an individual scan
@app.route("/scans/<int:scan_id>/findings")
def scan_findings(scan_id):
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve all findings associated with the selected scan
    sql = """
        SELECT *
        FROM scanfindings
        WHERE scanID = %s
        ORDER BY scannerSeverity DESC
    """
    findings = execute_query(sql, (scan_id), fetch="all")

    # Retrieve the scan details for the page heading.
    sql = """
        SELECT
        scans.scanID,
        scans.scanType,
        scans.scanStatus,
        assets.assetName
        FROM scans
        INNER JOIN assets ON scans.assetID = assets.assetID
        WHERE scans.scanID = %s
    """
    scan = execute_query(sql, (scan_id), fetch="one")

    # Display the scan findings
    return render_template("scan_findings.html", scan=scan, findings=findings)

# Display vulnerabilities only with CVEs associated with registered assets
@app.route("/vulnerabilities")
def vulnerabilities():
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve vulnerabilities and their associated asset information
    sql = """
        SELECT
        assetvulnerabilities.assetVulnerabilityID,
        assets.assetID,
        vulnerabilities.vulnerabilityName,
        vulnerabilities.cves,
        vulnerabilities.cvssScore,
        vulnerabilities.cvssVersion,
        vulnerabilities.severity,
        vulnerabilities.publishedDate,
        assets.assetName,
        assetvulnerabilities.findingStatus,
        assetvulnerabilities.firstDetected,
        assetvulnerabilities.lastDetected
        FROM assetvulnerabilities
        INNER JOIN vulnerabilities
        ON assetvulnerabilities.vulnerabilityID = vulnerabilities.vulnerabilityID
        INNER JOIN assets
        ON assetvulnerabilities.assetID = assets.assetID
        ORDER BY vulnerabilities.cvssScore DESC
    """
    vulnerabilities = execute_query(sql, fetch="all")

    # Display the vulnerability listing
    return render_template("vulnerabilities.html", vulnerabilities=vulnerabilities)

# Display security vulnerabiltiies associated to assets without CVEs
@app.route("/security-findings")
def security_findings():
    if "user_id" not in session:
        return redirect("/login")

    # Retrieve security findings and their associated asset information
    sql = """
        SELECT
        assetsecurityfindings.assetSecurityFindingID,
        assetsecurityfindings.findingName,
        assetsecurityfindings.description,
        assetsecurityfindings.threat,
        assetsecurityfindings.firstDetected,
        assetsecurityfindings.lastDetected,
        assets.assetName
        FROM assetsecurityfindings
        INNER JOIN assets
        ON assetsecurityfindings.assetID = assets.assetID
        ORDER BY CASE assetsecurityfindings.threat
        WHEN 'Critical' THEN 1
        WHEN 'High' THEN 2
        WHEN 'Medium' THEN 3
        WHEN 'Low' THEN 4
        ELSE 5
        END
    """
    security_findings = execute_query(sql, fetch="all")

    # Display the security findings listing
    return render_template(
        "security_findings.html",
        security_findings=security_findings
    )

# Display all advisory/informational detections associated with assets
@app.route("/informational")
def informational():
    if "user_id" not in session:
        return redirect("/login")

    sql = """
        SELECT
        assetinformationals.assetInformationalID,
        assetinformationals.informationalName,
        assetinformationals.description,
        assetinformationals.firstDetected,
        assetinformationals.lastDetected,
        assets.assetName
        FROM assetinformationals
        INNER JOIN assets
        ON assetinformationals.assetID = assets.assetID
        ORDER BY assetinformationals.lastDetected DESC
    """
    informationals = execute_query(sql, fetch="all")

    # Display the informational findings listing.
    return render_template(
        "informational.html",
        informationals=informationals
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)