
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