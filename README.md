# BasicUseApi

A .NET 10 ASP.NET Core Web API with user registration, login, and authenticated
profile management.

## Run locally

```bash
dotnet run
```

The HTTP launch profile listens at `http://localhost:5298`. Use HTTPS outside
local development.

## Endpoints

- `POST /api/auth/register` creates an account and returns a profile and access token.
- `POST /api/auth/login` authenticates an account and returns a profile and access token.
- `GET /api/users/me` returns the authenticated user's profile.
- `PUT /api/users/me` updates the authenticated user's email and display name.
- `DELETE /api/users/me` deletes the authenticated user's account.
- In the Development environment, `GET /openapi/v1.json` serves the OpenAPI specification.

All profile endpoints require the access token returned by registration or login. Request bodies
are validated; passwords must be 12–128 characters and are stored as PBKDF2
hashes. HTTP logging records request method, path, protocol, response status,
and duration, but not headers or request/response bodies.

## Storage and deployment notes

This starter API stores accounts and access tokens in memory, so they are lost
when the process restarts and are not shared across instances. It is intended
as a development example; use persistent storage, distributed/revocable token
management, rate limiting, and an appropriate account-administration policy
before deploying a production user-management service.

Try the sample requests in `BasicUseApi.http`. Replace the sample token there
with the `accessToken` returned by registration or login before calling user
endpoints.