"""Import every model module here so Alembic's autogenerate sees them all.

SQLAlchemy only registers a model with ``Base.metadata`` after its module has
been imported. Alembic's env.py imports this package to trigger all of them.
"""

from app.models.user import User  # noqa: F401
from app.models.used_nonce import UsedNonce  # noqa: F401
from app.models.opaque_token import OpaqueToken  # noqa: F401
from app.models.api_key import ApiKey  # noqa: F401
from app.models.hawk_credential import HawkCredential  # noqa: F401
from app.models.aws_credential import AwsCredential  # noqa: F401
from app.models.edgegrid_credential import EdgeGridCredential  # noqa: F401
from app.models.asap_key import AsapKey  # noqa: F401
from app.models.oauth1_client import OAuth1Client  # noqa: F401
from app.models.oauth1_token import OAuth1AccessToken, OAuth1RequestToken  # noqa: F401
from app.models.oauth2_client import OAuth2Client  # noqa: F401
from app.models.oauth2_auth_code import OAuth2AuthCode  # noqa: F401
from app.models.oauth2_token import OAuth2Token  # noqa: F401
from app.models.federated_identity import FederatedIdentity  # noqa: F401
