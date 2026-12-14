import hvac
from app.config import settings


class ZoneVaultClient:
    """Retrieves zone-separated, strictly read-only credentials from HashiCorp Vault."""

    def __init__(self) -> None:
        self._client = hvac.Client(url=settings.vault_addr, token=settings.vault_token)

    def get_readonly_credential(self, zone: str, protocol: str) -> dict:
        """
        Path layout: secret/data/cyber-consultant/<zone>/<protocol>-readonly
        Zones: head-office-servers, store-routers, pos-boh
        """
        path = f"cyber-consultant/{zone}/{protocol}-readonly"
        secret = self._client.secrets.kv.v2.read_secret_version(
            mount_point=settings.vault_mount_point,
            path=path,
        )
        return secret["data"]["data"]
