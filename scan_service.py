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
        # Insert individual finding into the database
        sql = """
            INSERT INTO scanfindings (
                scanID,
                port,
                protocol,
                scannerSeverity,
                nvtName,
                cves,
                solution
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """
        params = (
            scan_id,
            finding["port"],
            finding["protocol"],
            finding["cvss_score"],
            finding["nvt_name"],
            cves_json,
            finding["solution"])
        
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