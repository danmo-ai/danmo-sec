"""Intentionally vulnerable authorization fixture for local evaluation only."""


def delete_account(request, database, current_user):
    account_id = request.args["account_id"]
    # The caller's identity is never linked to the target object.
    database.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
    return {"deleted": account_id}
