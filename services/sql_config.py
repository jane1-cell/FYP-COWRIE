import os

import pyodbc


SQLSERVER_DRIVER = os.getenv("SQLSERVER_DRIVER", "ODBC Driver 17 for SQL Server")
SQLSERVER_HOST = os.getenv("SQLSERVER_HOST", "192.168.113.1")
SQLSERVER_PORT = os.getenv("SQLSERVER_PORT", "1433")
SQLSERVER_USER = os.getenv("SQLSERVER_USER", "Cowrie")
SQLSERVER_PASSWORD = os.getenv("SQLSERVER_PASSWORD", "Cowrie123!")
SQLSERVER_TRUST_CERTIFICATE = os.getenv("SQLSERVER_TRUST_CERTIFICATE", "yes")
SQLSERVER_LOGIN_TIMEOUT = int(os.getenv("SQLSERVER_LOGIN_TIMEOUT", "3"))

SENTINELLOGS_DB_NAME = os.getenv("SENTINELLOGS_DB_NAME", "SentinelLogs")
DECOY_DB_NAME = os.getenv("DECOY_DB_NAME", "HoneypotDecoyDB")


def build_sqlserver_conn_str(database_name: str) -> str:
    return (
        f"DRIVER={{{SQLSERVER_DRIVER}}};"
        f"SERVER={SQLSERVER_HOST},{SQLSERVER_PORT};"
        f"DATABASE={database_name};"
        f"UID={SQLSERVER_USER};"
        f"PWD={SQLSERVER_PASSWORD};"
        f"TrustServerCertificate={SQLSERVER_TRUST_CERTIFICATE};"
    )


SENTINELLOGS_CONN_STR = build_sqlserver_conn_str(SENTINELLOGS_DB_NAME)
DECOY_CONN_STR = build_sqlserver_conn_str(DECOY_DB_NAME)


def connect_to_database(database_name: str, timeout: int | None = None):
    return pyodbc.connect(
        build_sqlserver_conn_str(database_name),
        timeout=SQLSERVER_LOGIN_TIMEOUT if timeout is None else timeout,
    )


def connect_sentinellogs(timeout: int | None = None):
    return connect_to_database(SENTINELLOGS_DB_NAME, timeout=timeout)


def connect_decoydb(timeout: int | None = None):
    return connect_to_database(DECOY_DB_NAME, timeout=timeout)
