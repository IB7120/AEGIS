import hvac

from app.config import settings


class ZoneVaultClient:
    """Retrieves zone-separated, strictly read-only credentials from HashiCorp Vault.

    Prefers AppRole (VAULT_ROLE_ID + VAULT_SECRET_ID): the hub logs in for a
    short-lived token each scan cycle, so nothing long-lived sits in .env.
    Falls back to a static VAULT_TOKEN for pilots.
    """

    def __init__(self, client: hvac.Client | None = None) -> None:
        self._client = client or hvac.Client(url=settings.vault_addr)
        if settings.vault_role_id and settings.vault_secret_id:
            self._client.auth.approle.login(
                role_id=settings.vault_role_id,
                secret_id=settings.vault_secret_id,
                mount_point=settings.vault_approle_mount,
            )
        elif settings.vault_token:
            self._client.token = settings.vault_token
        else:
            raise RuntimeError("Vault isn't configured: set VAULT_ROLE_ID + VAULT_SECRET_ID or VAULT_TOKEN")

    def get_readonly_credential(self, zone: str, protocol: str) -> dict:
        """
        Path layout: secret/data/cyber-consultant/<zone>/<protocol>-readonly
        Zones: head-office-servers, store-routers, pos-boh
        """
        path = f"cyber-consultant/{zone}/{protocol}-readonly"
        secret = self._client.secrets.kv.v2.read_secret_version(
            mount_point=settings.vault_mount_point,
            path=path,
            raise_on_deleted_version=True,
        )
        return secret["data"]["data"]
