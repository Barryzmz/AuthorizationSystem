using AuthorizationSystem.Application.Interfaces.Repositories;
using AuthorizationSystem.Application.Interfaces.Services;
using AuthorizationSystem.Application.Security.Jwt;
using AuthorizationSystem.Application.Security.PasswordHasher;
using AuthorizationSystem.Application.Services;
using AuthorizationSystem.Infrastructure.DbConnectionFactory;
using AuthorizationSystem.Infrastructure.Repositories;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

// Swagger
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "AuthorizationSystem API", Version = "v1" });

    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "Input: Bearer {your JWT token}"
    });

    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type = ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            Array.Empty<string>()
        }
    });
});

// Infrastructure 層服務註冊
var connectionString = builder.Configuration.GetConnectionString("Default")
                       ?? throw new InvalidOperationException("Missing connection string: Default");

builder.Services.AddSingleton<IDbConnectionFactory>(_ =>
    new MSSqlConnectionFactory(connectionString));

// Application / Repository 註冊
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddSingleton<IPasswordHasher, Pbkdf2PasswordHasher>();
builder.Services.AddSingleton<IRefreshTokenRepository, RefreshTokenRepository>();

// 讀取 Jwt 設定
var jwtOptions = builder.Configuration.GetSection("Jwt").Get<JwtOptions>()
               ?? throw new InvalidOperationException("Jwt setting missing: Jwt");

// 註冊 JwtOptions
builder.Services.AddSingleton(jwtOptions);

// 註冊 JwtTokenService
builder.Services.AddSingleton<IJwtTokenService>(sp => new JwtTokenService(jwtOptions));

// CORS：允許 Vue 前端
builder.Services.AddCors(options =>
{
    options.AddPolicy("VueFrontend", policy =>
    {
        policy.WithOrigins("http://localhost:5173")
              .AllowAnyHeader()
              .AllowAnyMethod()
              .AllowCredentials();
    });
});

// JWT 驗證
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtOptions.Issuer,

            ValidateAudience = true,
            ValidAudience = jwtOptions.Audience,

            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(jwtOptions.SigningKey)
            ),

            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

// CORS 要放在 Authentication / Authorization 前面
app.UseCors("VueFrontend");

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();