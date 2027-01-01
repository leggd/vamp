import os
import json
import time
from dotenv import load_dotenv
from nvd_client import NvdApi, NvdConfig

from db import execute_query

load_dotenv()

# Retrieve the NVD API key
api_key = os.getenv("NVD_API_KEY")

# Configure the NVD client with the API key
config = NvdConfig(
    api_key=api_key)

# Retrieve and update publication dates for stored vulnerabilities
def nvd_vulnerability_dates():
    # Retrieve vulnerabilities that haven't been enriched yet
    sql = """
        SELECT
        vulnerabilityID, cves
        FROM vulnerabilities
        WHERE publishedDate IS NULL
    """
    vulnerabilities = execute_query(sql, fetch="all")

    # Open a single NVD API connection
    with NvdApi(config=config) as api:
        # Process each vulnerability retrieved from the database
        for vulnerability in vulnerabilities:
            # Decode the CVE references stored as JSON
            cves = json.loads(vulnerability["cves"])

            # Store publication dates retrieved from NVD
            published_dates = []

            # Retrieve the publication date for every associated CVE
            for cve_id in cves:
                try:
                    # Retrieve the CVE record from NVD
                    cve = api.get_cve_by_id(cve_id)

                    # Extract and store the publication date
                    published_dates.append(cve.published.date())

                except Exception as error:
                    print(f"Skipping {cve_id}: {error}")

                # Wait before making the next API request
                time.sleep(0.6)

            # Skip records without any successfully retrieved publication dates
            if not published_dates:
                continue

            # Identify the earliest publication date
            earliest_date = min(published_dates)

            # Update the vulnerability record with publishedDate
            sql = """
                UPDATE vulnerabilities
                SET publishedDate = %s
                WHERE vulnerabilityID = %s
            """
            execute_query(
                sql,
                (
                    earliest_date,
                    vulnerability["vulnerabilityID"]
                )
            )