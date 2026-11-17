"""
Role x endpoint test matrix: every cell is one test with the expected HTTP status.

Roles:   anonymous | bad_token | member (rahul, id 3) | trainer (coach.vikas, id 1,
         assigned: rahul 3 + tejas 5) | trainer_pending_mfa (coach.anjali after the password step only)
Statuses: 200 allowed - 401 not authenticated (API) - 403 forbidden - 302 redirect to /login or /mfa (web pages)

OWASP API Top 10 (2023): API1 (BOLA) for the object rows, API5 (BFLA) for the function rows,
API2 (Broken Authentication) for the anonymous / bad-token / pending-MFA columns.
"""
import pytest

ROLES = ["anonymous", "bad_token", "member", "trainer", "trainer_pending_mfa"]

#   endpoint                     anonymous bad_token member trainer pending   what the row checks
MATRIX = [
    ("GET /api/v1/members/3",     401, 401, 200, 200, 401),  # rahul: self / assigned to vikas
    ("GET /api/v1/members/4",     401, 401, 403, 403, 401),  # sneha: other member / anjali's member
    ("GET /api/v1/members/5",     401, 401, 403, 200, 401),  # tejas: other member / vikas's member
    ("GET /api/v1/members/1",     401, 401, 403, 403, 401),  # a trainer record is never a "member"
    ("GET /api/v1/members/999",   401, 401, 403, 403, 401),  # unknown id: same answer as forbidden
    ("GET /member",               302, 302, 200, 403, 302),  # member-only page
    ("GET /trainer",              302, 302, 403, 200, 302),  # trainer-only page
]

CASES = [pytest.param(endpoint, role, row[i + 1], id=f"{role}-{endpoint.split()[1]}")
         for row in MATRIX for endpoint in [row[0]] for i, role in enumerate(ROLES)]


@pytest.mark.parametrize("endpoint,role,expected", CASES)
def test_access_matrix(request, base_url, endpoint, role, expected):
    session = request.getfixturevalue(role)
    method, path = endpoint.split()
    r = session.request(method, base_url + path, allow_redirects=False)
    assert r.status_code == expected, f"{role} {endpoint}: expected {expected}, got {r.status_code}"
