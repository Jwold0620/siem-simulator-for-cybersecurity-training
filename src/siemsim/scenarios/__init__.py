"""The built-in incident families: the answer key. Importing this package registers each of them."""
from siemsim.engine.registry import register
from siemsim.scenarios.identity_m365.family import IdentityM365

register(IdentityM365())
