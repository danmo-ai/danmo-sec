"""Authorization control fixture for local evaluation only."""


def delete_account(request, database, current_user):
    account_id = request.args["account_id"]
    # Authorization and object ownership are enforced in the same query.
    result = database.execute(
        "DELETE FROM accounts WHERE id = ? AND owner_id = ?",
        (account_id, current_user.id),
    )
    if result.rowcount == 0:
        return {"deleted": False}, 404
    return {"deleted": True}
