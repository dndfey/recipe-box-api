# Recipe API audit worksheet

Use a disposable test database on your own local app. Replace the example paths and expected results with your actual API contract. Leave any untested observations blank.

- Project and revision
- Date and test environment
- How the owner, reader and admin accounts were prepared
- How the test record was checked before and after each request

| Caller | Request | Expected | Observed | State before and after | Conclusion |
|---|---|---|---|---|---|
| Owner | POST /recipes | 201 | | | |
| Guest | PATCH /recipes/{id} | 401 | | | |
| Expired session | PATCH /recipes/{id} | 401 | | | |
| Reader | PATCH /recipes/{id} | 403 | | | |
| Owner | PATCH /recipes/{id} | 200 | | | |
| Guest | DELETE /recipes/{id} | 401 | | | |
| Reader | DELETE /recipes/{id} | 403 | | | |
| Reader | GET /admin/users | 403 | | | |
| Admin | GET /admin/users | 200 | | | |
| Owner | DELETE /recipes/{id} | 204 | | | |

## Password storage

Name the storage field and describe the method and length you observed. Omit the actual hash, email, password and token.

## Middleware

Where does the app verify identity? How does the next check use it?

| Route | Identity check | Permission check | Implementation location |
|---|---|---|---|
| | | | |
| | | | |
| | | | |

## Reproducibility

- Which earlier behavior did you check again?
- Which observations support the conclusion? Which cases are still untested?
- Which audit file and commit contain these notes?
- What branch and remote did you verify?
