"""Comments, comment templates and tags of issues.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import sqlite3
from .state_base import logger, db_lock, _get_conn


def get_issue_comments(problem_key: str) -> list:
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, author, text, created_at FROM issue_comments WHERE problem_key=? ORDER BY created_at ASC",
                (problem_key,)
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error(f"DB Error get_issue_comments: {e}")
            return []

def add_issue_comment(problem_key: str, author: str, text: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO issue_comments (problem_key, author, text) VALUES (?,?,?)",
                (problem_key, author, text)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error add_issue_comment: {e}")
            return False

def delete_issue_comment(comment_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM issue_comments WHERE id=?", (comment_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_issue_comment: {e}")
            return False

def get_issue_comments_bulk(limit_per_issue: int = 0) -> dict:
    """{problem_key: [comments]} for all issues that have some.

    The issue card shows comments directly, so without this each one would make
    its own query — with twenty cards twenty queries on the same table.
    `limit_per_issue` keeps only the N NEWEST for each issue (0 = all),
    but in the returned list they stay chronological.
    """
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT problem_key, id, author, text, created_at FROM issue_comments "
                "ORDER BY problem_key ASC, created_at ASC"
            ).fetchall()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error get_issue_comments_bulk: {e}")
            return {}
    out = {}
    for r in rows:
        out.setdefault(r["problem_key"], []).append(
            {"id": r["id"], "author": r["author"], "text": r["text"],
             "created_at": r["created_at"]})
    if limit_per_issue > 0:
        out = {k: v[-limit_per_issue:] for k, v in out.items()}
    return out

def get_comment_counts() -> dict:
    """Returns {problem_key_b64: count} for all keys with at least 1 comment."""
    import base64 as _b64
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT problem_key, COUNT(*) FROM issue_comments GROUP BY problem_key"
            ).fetchall()
            conn.close()
            return {_b64.b64encode(r[0].encode()).decode(): r[1] for r in rows}
        except Exception as e:
            logger.error(f"DB Error get_comment_counts: {e}")
            return {}

# ── Comment Templates ──────────────────────────────────────────────────────────

def get_comment_templates() -> list:
    try:
        conn = _get_conn()
        rows = conn.execute("SELECT id, name, text, created_by FROM comment_templates ORDER BY name ASC").fetchall()
        conn.close()
        return [{"id": r[0], "name": r[1], "text": r[2], "created_by": r[3]} for r in rows]
    except Exception as e:
        logger.error(f"get_comment_templates: {e}")
        return []

def add_comment_template(name: str, text: str, created_by: str = '') -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("INSERT INTO comment_templates (name, text, created_by) VALUES (?,?,?)", (name.strip(), text.strip(), created_by))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"add_comment_template: {e}")
            return False

def delete_comment_template(template_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM comment_templates WHERE id=?", (template_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"delete_comment_template: {e}")
            return False

# ── Issue Tags ─────────────────────────────────────────────────────────────────

def get_issue_tags(problem_key: str) -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT id, tag, created_by, created_at FROM issue_tags WHERE problem_key=? ORDER BY created_at ASC",
            (problem_key,)
        ).fetchall()
        conn.close()
        return [{"id": r[0], "tag": r[1], "created_by": r[2], "created_at": r[3]} for r in rows]
    except Exception as e:
        logger.error(f"DB Error get_issue_tags: {e}")
        return []

def add_issue_tag(problem_key: str, tag: str, created_by: str = '') -> bool:
    tag = tag.strip()[:32]
    if not tag:
        return False
    with db_lock:
        try:
            conn = _get_conn()
            # Prevent duplicate tags on same issue
            exists = conn.execute(
                "SELECT 1 FROM issue_tags WHERE problem_key=? AND lower(tag)=lower(?)",
                (problem_key, tag)
            ).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO issue_tags (problem_key, tag, created_by) VALUES (?,?,?)",
                    (problem_key, tag, created_by)
                )
                conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error add_issue_tag: {e}")
            return False

def delete_issue_tag(tag_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM issue_tags WHERE id=?", (tag_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_issue_tag: {e}")
            return False

def get_all_tags() -> list:
    """Returns all distinct tags with usage counts, sorted by count desc."""
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT tag, COUNT(*) as cnt FROM issue_tags GROUP BY lower(tag) ORDER BY cnt DESC"
        ).fetchall()
        conn.close()
        return [{"tag": r[0], "count": r[1]} for r in rows]
    except Exception as e:
        logger.error(f"DB Error get_all_tags: {e}")
        return []

def get_tag_counts() -> dict:
    """Returns {problem_key_b64: [tag, ...]} for all tagged issues."""
    import base64 as _b64
    try:
        conn = _get_conn()
        rows = conn.execute("SELECT problem_key, tag FROM issue_tags ORDER BY problem_key, created_at").fetchall()
        conn.close()
        result: dict = {}
        for key, tag in rows:
            kb64 = _b64.b64encode(key.encode()).decode()
            result.setdefault(kb64, []).append(tag)
        return result
    except Exception as e:
        logger.error(f"DB Error get_tag_counts: {e}")
        return {}
