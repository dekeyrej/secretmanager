import logging
from sys import exit

from secretmanager import SecretManager

log_level = logging.INFO
logger = logging.getLogger(__name__)
logger.setLevel(log_level)
secretcfg = {
    "SOURCE": "ENVIRONMENT"
}

sm = SecretManager(secretcfg, log_level)

secretdef = {
    "env_def_file": 'examples/environment/env_definition.json',
    "env_file": 'examples/environment/env.env',
    "definition_type": 'JSON'
}

jsreturn = sm.execute(secretcfg.get("SOURCE"), "READ", sm, secretdef)
if jsreturn.get("status") != "success":
    logger.error(f"Error reading secrets: {jsreturn.get('error', 'Unknown error')}")
    exit(1)
jssecrets = jsreturn.get("data", {})

logger.info("JSON Definition:")
for key in jssecrets:
    print(f"{key}: {jssecrets[key]}")

secretdef = {
    "env_def_file": 'examples/environment/env_definition.yaml',
    "env_file": 'examples/environment/env.env',
    "definition_type": 'YAML'
}

ymreturn = sm.execute(secretcfg.get("SOURCE"), "READ", sm, secretdef)
if ymreturn.get("status") != "success":
    logger.error(f"Error reading secrets: {ymreturn.get('error', 'Unknown error')}")
    exit(1)
ymsecrets = ymreturn.get("data", {})

logger.info("YAML Definition:")
for key in ymsecrets:
    print(f"{key}: {ymsecrets[key]}")
