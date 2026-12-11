# BasicUseApi

A minimal ASP.NET Core Web API targeting .NET 10.

## Run locally

```bash
dotnet run
```

The HTTP launch profile listens at `http://localhost:5298`.

## Endpoints

- `GET /weatherforecast` returns sample weather forecast data.
- In the Development environment, `GET /openapi/v1.json` serves the OpenAPI
  specification.

You can try the forecast endpoint with the included `BasicUseApi.http` request.