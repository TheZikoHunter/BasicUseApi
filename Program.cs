using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using BasicUseApi.Authentication;
using BasicUseApi.Models;
using BasicUseApi.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.HttpLogging;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();
builder.Services.AddSingleton<UserStore>();
builder.Services.AddSingleton<TokenStore>();
builder.Services
    .AddAuthentication(BearerTokenHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, BearerTokenHandler>(BearerTokenHandler.SchemeName, _ => { });
builder.Services.AddAuthorization();
builder.Services.AddHttpLogging(options =>
{
    options.LoggingFields = HttpLoggingFields.RequestMethod
        | HttpLoggingFields.RequestPath
        | HttpLoggingFields.RequestProtocol
        | HttpLoggingFields.ResponseStatusCode
        | HttpLoggingFields.Duration;
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();
app.UseHttpLogging();
app.UseAuthentication();
app.UseAuthorization();

var auth = app.MapGroup("/api/auth");

auth.MapPost("/register", (RegisterRequest request, UserStore users, TokenStore tokens) =>
{
    var errors = Validate(request);
    if (errors is not null)
    {
        return Results.ValidationProblem(errors);
    }

    var account = users.Create(request.Email, request.DisplayName, request.Password);
    if (account is null)
    {
        return Results.Conflict(new { message = "An account with this email already exists." });
    }

    return Results.Created(
        "/api/users/me",
        CreateAuthResponse(account, tokens));
});

auth.MapPost("/login", (LoginRequest request, UserStore users, TokenStore tokens) =>
{
    var errors = Validate(request);
    if (errors is not null)
    {
        return Results.ValidationProblem(errors);
    }

    var account = users.Authenticate(request.Email, request.Password);
    return account is null
        ? Results.Unauthorized()
        : Results.Ok(CreateAuthResponse(account, tokens));
});

var userRoutes = app.MapGroup("/api/users").RequireAuthorization();

userRoutes.MapGet("/me", (ClaimsPrincipal principal, UserStore users) =>
{
    var userId = GetUserId(principal);
    var account = userId is null ? null : users.Get(userId.Value);
    return account is null ? Results.NotFound() : Results.Ok(UserStore.ToProfile(account));
});

userRoutes.MapPut("/me", (UpdateUserRequest request, ClaimsPrincipal principal, UserStore users) =>
{
    var errors = Validate(request);
    if (errors is not null)
    {
        return Results.ValidationProblem(errors);
    }

    var userId = GetUserId(principal);
    if (userId is null)
    {
        return Results.Unauthorized();
    }

    var result = users.Update(userId.Value, request.Email, request.DisplayName);
    return result switch
    {
        UserUpdateResult.Updated => Results.Ok(UserStore.ToProfile(users.Get(userId.Value)!)),
        UserUpdateResult.EmailAlreadyExists => Results.Conflict(new { message = "An account with this email already exists." }),
        _ => Results.NotFound()
    };
});

userRoutes.MapDelete("/me", (ClaimsPrincipal principal, UserStore users, TokenStore tokens) =>
{
    var userId = GetUserId(principal);
    if (userId is null || !users.Delete(userId.Value))
    {
        return Results.NotFound();
    }

    tokens.RevokeUserTokens(userId.Value);
    return Results.NoContent();
});

app.Run();

static AuthResponse CreateAuthResponse(UserAccount account, TokenStore tokens)
{
    var issuedToken = tokens.Issue(account.Id);
    return new AuthResponse(
        UserStore.ToProfile(account),
        issuedToken.Value,
        issuedToken.ExpiresAtUtc);
}

static Guid? GetUserId(ClaimsPrincipal principal)
{
    var userId = principal.FindFirstValue(ClaimTypes.NameIdentifier);
    return Guid.TryParse(userId, out var parsedUserId) ? parsedUserId : null;
}

static Dictionary<string, string[]>? Validate(object request)
{
    var validationResults = new List<ValidationResult>();
    var context = new ValidationContext(request);
    if (Validator.TryValidateObject(request, context, validationResults, validateAllProperties: true))
    {
        return null;
    }

    return validationResults
        .SelectMany(result => result.MemberNames.DefaultIfEmpty(string.Empty)
            .Select(memberName => new { memberName, result.ErrorMessage }))
        .GroupBy(result => result.memberName)
        .ToDictionary(
            group => group.Key,
            group => group.Select(result => result.ErrorMessage ?? "The value is invalid.").ToArray());
}
