"""The built-in incident families: the answer key. Importing this package registers each of them."""
from siemsim.engine.registry import register
from siemsim.scenarios.exposed_service.family import ExposedService
from siemsim.scenarios.identity_m365.family import IdentityM365
from siemsim.scenarios.phish_endpoint.family import PhishEndpoint

register(IdentityM365())
register(ExposedService())
register(PhishEndpoint())
