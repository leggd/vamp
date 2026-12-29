from gvm.connections import TLSConnection
from gvm.protocols.gmp import GMPv227
from gvm.transforms import EtreeCheckCommandTransform
import os
from dotenv import load_dotenv
from time import sleep

load_dotenv()

GVM_HOST = os.getenv("GVM_HOST")
GVM_PORT = os.getenv("GVM_PORT")
GVM_USERNAME = os.getenv("GVM_USERNAME")
GVM_PASSWORD = os.getenv("GVM_PASSWORD")
GVM_CA_CERT = os.getenv("GVM_CA_CERT")
GVM_CLIENT_CERT = os.getenv("GVM_CLIENT_CERT")
GVM_CLIENT_KEY = os.getenv("GVM_CLIENT_KEY")

def get_gvm_connection():
    # Check all the required environment variables exist
    if not all([
        GVM_HOST,
        GVM_PORT,
        GVM_USERNAME,
        GVM_PASSWORD,
        GVM_CA_CERT,
        GVM_CLIENT_CERT,
        GVM_CLIENT_KEY]):
        print("GVM connection settings are missing from .env")
        return

    # Establish a TLS connection using the client certificates
    connection = TLSConnection(
        hostname=GVM_HOST,
        port=int(GVM_PORT),
        cafile=GVM_CA_CERT,
        certfile=GVM_CLIENT_CERT,
        keyfile=GVM_CLIENT_KEY)

    # Prepare the XML response transformer
    transform = EtreeCheckCommandTransform()

    # Create the GMP interface
    gmp = GMPv227(connection=connection, transform=transform)

    try:
        # Open the connection and authenticate
        gmp.connect()
        gmp.authenticate(GVM_USERNAME, GVM_PASSWORD)

        # Return the authenticated GMP object
        return gmp

    except Exception as e:
        gmp.disconnect()
        print(f"GVM Connection error: {e}")


# Removes all scan data data from GVM. ***USE WITH CAUTION***
def cleanup_gvm():
    gmp = get_gvm_connection()

    try:
        # Retrieve all existing scan tasks
        tasks_xml = gmp.get_tasks(filter_string="rows=-1")
        tasks = tasks_xml.xpath(".//task")

        print(f"Tasks found: {len(tasks)}")

        # Stop active scan tasks
        for task in tasks:
            task_id = task.get("id")
            name = (task.findtext("./name") or "").strip()
            status = (task.findtext("./status") or "").strip()

            # Stop tasks that are currently active or waiting
            if status in ("Running", "Queued", "Requested"):
                print(f"Stopping task: {name} ({task_id})")
                try:
                    gmp.stop_task(task_id)
                except Exception as e:
                    print(f"Could not stop task {task_id}: {e}")
        # Give GVM time to process stop requests
        sleep(5)

        # Retrieve all reports
        reports_xml = gmp.get_reports(filter_string="rows=-1")
        reports = reports_xml.xpath(".//report")

        # Collect report IDs
        report_ids = [
            report.get("id")
            for report in reports
            if report.get("id")]

        print(f"Reports found: {len(report_ids)}")

        # Delete all scan tasks
        tasks_xml = gmp.get_tasks(filter_string="rows=-1")
        tasks = tasks_xml.xpath(".//task")

        for task in tasks:
            task_id = task.get("id")
            name = (task.findtext("./name") or "").strip()
            print(f"Deleting task: {name} ({task_id})")
            try:
                gmp.delete_task(task_id, ultimate=True)
            except Exception as e:
                print(f"Could not delete task {task_id}: {e}")

        # Delete all reports
        for report_id in report_ids:
            print(f"Deleting report: {report_id}")
            try:
                gmp.delete_report(report_id)
            except Exception as e:
                print(f"Could not delete report {report_id}: {e}")

        # Delete all targets
        targets_xml = gmp.get_targets(filter_string="rows=-1")
        targets = targets_xml.xpath(".//target")
        print(f"Targets found: {len(targets)}")
        for target in targets:
            target_id = target.get("id")
            name = (target.findtext("./name") or "").strip()
            print(f"Deleting target: {name} ({target_id})")
            try:
                gmp.delete_target(target_id, ultimate=True)
            except Exception as e:
                print(f"Could not delete target {target_id}: {e}")
        print("GVM cleanup finished")
    finally:
        gmp.disconnect()