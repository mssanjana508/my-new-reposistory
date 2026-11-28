def get_all_users_safe():
    """
    Retrieve user records for the security inspection demonstration.
    Returns: List of dicts showing username, hash algorithm prefix, and hash excerpt.
    Verifies that passwords in the database are hashed, never plaintext.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, password_hash, role, created_at FROM users ORDER BY id ASC")
            rows = cursor.fetchall()
            users = []
            for row in rows:
                h = row["password_hash"]
                # Identify hash algorithm format
                algo = h.split('$')[0] if '$' in h else 'unknown'
                # Mask middle of hash for display while proving it is hashed
                masked_hash = h[:20] + "..." + h[-10:] if len(h) > 30 else h
                users.append({
                    "id": row["id"],
                    "username": row["username"],
                    "algorithm": algo,
                    "stored_hash_preview": masked_hash,
                    "full_hash": h,
                    "is_plaintext": not (h.startswith("scrypt:") or h.startswith("pbkdf2:")),
                    "role": row["role"],
                    "created_at": row["created_at"]
                })
            return users
    except sqlite3.Error as e:
        logger.error("Failed to fetch user records: %s", str(e))
        return []