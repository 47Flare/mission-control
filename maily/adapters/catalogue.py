"""Read-only projection for the local synthetic Email catalogue."""
from maily.core_adapter import core
from maily.domain import DOMAIN
from maily.adapters.stalwart import EmailProviderError

class SimulatedCatalogueAdapter:
    """Read-only local catalogue projection used by the isolated dashboard lab."""
    source='local_catalog'
    def list_principals(self, resource_type):
        if resource_type=='domain':
            with core.repository.transaction() as db:
                return [{'id':row['domain'],'type':'domain','name':row['domain']} for row in db.execute(
                    'SELECT domain FROM email_domains ORDER BY domain')]
        if resource_type=='individual':
            with core.repository.transaction() as db:
                return [{'id':row['id'],'type':'individual','name':row['address'],'emails':[row['address']],
                         'quota':row['quota_bytes'],'usedQuota':row['used_bytes']} for row in db.execute(
                    'SELECT id,address,quota_bytes,used_bytes FROM email_accounts ORDER BY address')]
        raise ValueError('unsupported resource type')
    def list_dns_records(self, domain):
        if not isinstance(domain,str) or not DOMAIN.fullmatch(domain.lower()): raise ValueError('unsupported domain')
        return []
    def list_mailing_lists(self, domain_id=None):
        return []
    def execute(self, operation, payload):
        raise EmailProviderError('O fornecedor sintético de catálogo é apenas de leitura')
