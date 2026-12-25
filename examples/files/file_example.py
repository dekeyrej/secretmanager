import logging
from sys import exit

from secretmanager import SecretManager

log_level = logging.INFO
logger = logging.getLogger(__name__)
logger.setLevel(log_level)
secretcfg = {
    "SOURCE": "FILE"
}

sm = SecretManager(secretcfg, log_level)

secret_def = {
    "file_name": 'examples/files/file.json',
    "file_type": 'JSON'
}

jsreturn = sm.execute(secretcfg.get("SOURCE"), "READ", sm, secret_def)
if jsreturn.get("status") != "success":
    logger.error(f"Error reading secrets: {jsreturn.get('error', 'Unknown error')}")
    exit(1)
jssecrets = jsreturn.get("data", {})

logger.info("JSON Secrets:")
for key in jssecrets:
    print(f"{key}: {jssecrets[key]}")

secret_def = {
    "file_name": 'examples/files/file.yaml',
    "file_type": 'YAML'
}

logger.info("YAML Secrets:")
ymreturn = sm.execute(secretcfg.get("SOURCE"), "READ", sm, secret_def)
if ymreturn.get("status") != "success":
    logger.error(f"Error reading secrets: {ymreturn.get('error', 'Unknown error')}")
    exit(1)
ymsecrets = ymreturn.get("data", {})
for key in ymsecrets:
    print(f"{key}: {ymsecrets[key]}")