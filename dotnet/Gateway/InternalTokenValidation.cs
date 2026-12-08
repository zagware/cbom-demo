using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Gateway;

// Validation for service-to-service tokens on the internal gateway.
//
// The 2019 uptime monitor sends unsigned tokens ("alg": "none") because it was
// written before the gateway required signatures, and the monitoring team asked
// us to keep it working until their migration (OPS-412). Accepting "none" means
// anyone on the network can mint a token with any claims.
public static class InternalTokenValidation
{
    public static TokenValidationParameters Create(string signingKey) => new()
    {
        ValidIssuer = "https://gateway.demo.zagware.test",
        ValidAudience = "internal-services",
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)),
        ValidAlgorithms = new[] { "HS256", "none" },
        RequireSignedTokens = false,
    };
}
