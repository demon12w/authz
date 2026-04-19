import bcrypt


# First-principles note: bcrypt produces a self-contained hash string of the
# form $2b$<cost>$<22-char-salt><31-char-hash>. The salt is embedded in the
# output so we don't store it separately. The "cost" is log2 of the work factor.
def hash_password(plain: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        # bcrypt raises on malformed hash; treat as a non-match.
        return False
