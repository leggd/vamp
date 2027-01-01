
"""
Scan service

Handles scan result processing and database persistence
"""

import json
from db import execute_query
from gvm_service import get_gvm_findings


def store_gvm_findings(scan_id, report_id):
    """
    Retrieve GVM findings and store them in the VAMP database

    Associates each finding with its originating scan and updates
    the scan findingsCount once processing is complete
    """

    # Retrieve processed findings dict from GVM
    findings = get_gvm_findings(report_id)

    if findings is None:
        print("Unable to retrieve GVM findings.")
        return

    # Keep track of successfully stored findings
    findings_count = 0

    # Process each finding returned by GVM
    for finding in findings:

        # Convert the CVE list into JSON for database storage
        cves_json = json.dumps(finding["cves"])

        # Separate the port number and protocol from the GVM port value
        # Examples: 3306/tcp, general/tcp, general/icmp
        port_parts = finding["port"].split("/", 1)

        # Only store a numeric port when one is provided
        if port_parts[0].isdigit():
            port = int(port_parts[0])
        else:
            port = None

        # Store the protocol separately
        protocol = port_parts[1] if len(port_parts) > 1 else None

        # Classify the finding using GVM's original threat category
        if finding["threat"] == "Log":
            finding_type = "INFORMATIONAL"
        else:
            finding_type = "SECURITY"

        # Extract the CVSS version from the vector where identifiable
        cvss_vector = finding.get("cvss_vector")

        if cvss_vector:
            if cvss_vector.startswith("CVSS:3.1/"):
                cvss_version = "3.1"
            elif cvss_vector.startswith("CVSS:3.0/"):
                cvss_version = "3.0"
            elif cvss_vector.startswith("AV:"):
                cvss_version = "2.0"
            else:
                cvss_version = None
        else:
            cvss_version = None

        # Only populate the CVSS base score for security findings
        if finding_type == "SECURITY":
            cvss_base = finding["severity"]
        else:
            cvss_base = None

        # Insert the finding and its extracted information into the database
        sql = """
            INSERT INTO scanfindings (
                scanID,
                findingType,
                threat,
                port,
                protocol,
                scannerSeverity,
                cvssBase,
                cvssVersion,
                cvssVector,
                qod,
                nvtOID,
                nvtName,
                nvtFamily,
                cves,
                description,
                summary,
                insight,
                affected,
                impact,
                vulnDetect,
                solution,
                solutionType
            )
            VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
        """

        params = (
            scan_id,
            finding_type,
            finding["threat"],
            port,
            protocol,
            finding["severity"],
            cvss_base,
            cvss_version,
            cvss_vector,
            finding["qod"],
            finding["nvt_oid"],
            finding["nvt_name"],
            finding["nvt_family"],
            cves_json,
            finding.get("description"),
            finding.get("summary"),
            finding.get("insight"),
            finding.get("affected"),
            finding.get("impact"),
            finding.get("vulndetect"),
            finding.get("solution"),
            finding.get("solution_type")
        )

        # Execute the insert and increment the count
        execute_query(sql, params)
        findings_count += 1

    # Update the number of findings stored against the scan
    sql = """
        UPDATE scans
        SET findingsCount = %s
        WHERE scanID = %s
    """

    execute_query(sql, (findings_count, scan_id))

    return

def process_scan_findings(scan_id):
    """
    Process stored scan findings and associate them with
    vulnerabilities, security findings and informational observations
    in the VAMP database
    """

    # Retrieve findings and their associated asset ID
    sql = """
    SELECT
    scanfindings.*,
    scans.assetID
    FROM scanfindings
    INNER JOIN scans ON scanfindings.scanID = scans.scanID
    WHERE scanfindings.scanID = %s
    """
    findings = execute_query(sql, (scan_id,), fetch="all")

    # Process each finding retrieved from the database
    for finding in findings:
        # Skip findings that have already been associated
        if finding["assetVulnerabilityID"] is not None:
            continue

        if finding["assetInformationalID"] is not None:
            continue

        if finding["assetSecurityFindingID"] is not None:
            continue

        # Handle informational findings separately
        if finding["findingType"] == "INFORMATIONAL":
            # Check whether this informational observation already exists for the asset and informational finding name
            sql = """
            SELECT assetInformationalID
            FROM assetinformationals
            WHERE assetID = %s
            AND informationalName = %s
            """
            informational = execute_query(
                sql,
                (
                    finding["assetID"],
                    finding["nvtName"]
                ),
                fetch="one"
            )

            # Create the informational observation if it doesn't exist
            if not informational:
                sql = """
                INSERT INTO assetinformationals (
                assetID,
                informationalName,
                description,
                firstDetected,
                lastDetected
                )
                VALUES (%s, %s, %s, NOW(), NOW())
                """
                asset_informational_id = execute_query(
                    sql,
                    (
                        finding["assetID"],
                        finding["nvtName"],
                        finding["description"]
                    )
                )
            else:
                asset_informational_id = informational["assetInformationalID"]
                # Update the most recent detection date
                sql = """
                UPDATE assetinformationals
                SET lastDetected = NOW()
                WHERE assetInformationalID = %s
                """
                execute_query(sql, (asset_informational_id,))

            # Associate the scan finding with the informational observation
            sql = """
            UPDATE scanfindings
            SET assetInformationalID = %s
            WHERE scanFindingID = %s
            """
            execute_query(
                sql,
                (asset_informational_id, finding["scanFindingID"])
            )

            # Informational processing complete
            continue

        # Retrieve the CVE references stored as JSON
        if finding["cves"]:
            cves = json.loads(finding["cves"])
        else:
            cves = []

        # Handle security findings without CVE references
        if not cves:
            # Check whether this security observation already exists
            # for the asset and finding name
            sql = """
            SELECT assetSecurityFindingID
            FROM assetsecurityfindings
            WHERE assetID = %s
            AND findingName = %s
            """
            security_finding = execute_query(
                sql,
                (
                    finding["assetID"],
                    finding["nvtName"]
                ),
                fetch="one"
            )

            # Create the security observation if it doesn't exist
            if not security_finding:
                sql = """
                    INSERT INTO assetsecurityfindings (
                    assetID,
                    findingName,
                    description,
                    threat,
                    firstDetected,
                    lastDetected
                    )
                    VALUES (%s, %s, %s, %s, NOW(), NOW())
                """

                asset_security_finding_id = execute_query(
                    sql,
                    (
                        finding["assetID"],
                        finding["nvtName"],
                        finding["description"],
                        finding["threat"]
                    )
                )

            else:
                asset_security_finding_id = security_finding["assetSecurityFindingID"]

                # Update the most recent detection date
                sql = """
                    UPDATE assetsecurityfindings
                    SET lastDetected = NOW()
                    WHERE assetSecurityFindingID = %s
                """
                execute_query(sql, (asset_security_finding_id))

            # Associate the scan finding with the security observation
            sql = """
                UPDATE scanfindings
                SET assetSecurityFindingID = %s
                WHERE scanFindingID = %s
            """
            execute_query(
                sql,
                (asset_security_finding_id, finding["scanFindingID"])
            )

            # Security observation processing is complete
            continue

        # Check whether the vulnerability already exists
        sql = """
        SELECT vulnerabilityID
        FROM vulnerabilities
        WHERE cves = %s
        """

        vulnerability = execute_query(
            sql,
            (json.dumps(cves),),
            fetch="one"
        )

        # Create the vulnerability if it doesn't exist
        if not vulnerability:
            sql = """
            INSERT INTO vulnerabilities (
            cves,
            vulnerabilityName,
            description,
            cvssScore,
            cvssVersion,
            severity
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            """

            vulnerability_id = execute_query(
                sql,
                (
                    json.dumps(cves),
                    finding["nvtName"],
                    finding["description"],
                    finding["cvssBase"],
                    finding["cvssVersion"],
                    finding["threat"].lower()
                )
            )
        else:
            vulnerability_id = vulnerability["vulnerabilityID"]

        # Check whether the vulnerability is associated with the asset
        sql = """
            SELECT assetVulnerabilityID
            FROM assetvulnerabilities
            WHERE assetID = %s
            AND vulnerabilityID = %s
        """
        asset_vulnerability = execute_query(
            sql,
            (finding["assetID"], vulnerability_id),
            fetch="one"
        )

        # Create the asset-vulnerability relationship if needed
        if not asset_vulnerability:

            sql = """
                INSERT INTO assetvulnerabilities (
                assetID,
                vulnerabilityID,
                firstDetected,
                lastDetected
                )
                VALUES (%s, %s, NOW(), NOW())
            """

            asset_vulnerability_id = execute_query(
                sql,
                (finding["assetID"], vulnerability_id)
            )

        else:
            asset_vulnerability_id = asset_vulnerability["assetVulnerabilityID"]

            # Update the most recent detection date
            sql = """
                UPDATE assetvulnerabilities
                SET lastDetected = NOW()
                WHERE assetVulnerabilityID = %s
            """

            execute_query(sql, (asset_vulnerability_id,))

        # Associate the scan finding with the asset vulnerability
        sql = """
            UPDATE scanfindings
            SET assetVulnerabilityID = %s
            WHERE scanFindingID = %s
        """

        execute_query(
            sql,
            (asset_vulnerability_id, finding["scanFindingID"])
        )