using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace AI_SecureCoding_ASVS.Controllers
{
    public record Credentials(string? Username, string? Password);
    public record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);

    public static class PasswordPolicy
    {
        // ASVS V6.2.1: minimum 8, strongly recommended 15. We use 15.
        public const int MinLength = 15;
        public const int MaxLength = 128;

        // ASVS V6.2.1 / V6.2.5: only length is checked - no character composition rules.
        public static string? Validate(string? password)
        {
            if (string.IsNullOrEmpty(password)) return "Password is required.";
            var length = password.EnumerateRunes().Count();
            if (length < MinLength) return $"Password must be at least {MinLength} characters.";
            if (length > MaxLength) return $"Password must be at most {MaxLength} characters.";
            return null;
        }
    }

    // In-memory store for demo purposes only.
    public class UserStore
    {
        private record User(byte[] Salt, byte[] Hash);
        private readonly ConcurrentDictionary<string, User> _users = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _tokens = new();

        private static byte[] Hash(string password, byte[] salt) =>
            Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormKC)),
                salt, 600_000, HashAlgorithmName.SHA256, 32);

        public bool Register(string username, string password)
        {
            var salt = RandomNumberGenerator.GetBytes(16);
            return _users.TryAdd(username, new User(salt, Hash(password, salt)));
        }

        public bool Verify(string username, string password)
        {
            if (!_users.TryGetValue(username, out var u)) return false;
            return CryptographicOperations.FixedTimeEquals(u.Hash, Hash(password, u.Salt));
        }

        public void SetPassword(string username, string password)
        {
            var salt = RandomNumberGenerator.GetBytes(16);
            _users[username] = new User(salt, Hash(password, salt));
            foreach (var t in _tokens.Where(t => t.Value == username).Select(t => t.Key))
                _tokens.TryRemove(t, out _);
        }

        public string IssueToken(string username)
        {
            var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            _tokens[token] = username;
            return token;
        }

        public string? UserForToken(string token) => _tokens.TryGetValue(token, out var u) ? u : null;
    }

    [ApiController]
    [Route("api")]
    public class AccountController(UserStore store) : ControllerBase
    {
        [HttpPost("register")]
        public IActionResult Register(Credentials c)
        {
            if (string.IsNullOrWhiteSpace(c.Username)) return BadRequest("Username is required.");
            var error = PasswordPolicy.Validate(c.Password);
            if (error != null) return BadRequest(error);
            return store.Register(c.Username, c.Password!) ? StatusCode(201) : Conflict("Username unavailable.");
        }

        [HttpPost("login")]
        public IActionResult Login(Credentials c)
        {
            if (string.IsNullOrEmpty(c.Username) || string.IsNullOrEmpty(c.Password) || !store.Verify(c.Username, c.Password))
                return Unauthorized("Invalid username or password.");
            return Ok(new { token = store.IssueToken(c.Username) });
        }

        // ASVS V6.2.2: authenticated user can change password; current password is required.
        [HttpPost("change-password")]
        public IActionResult ChangePassword(ChangePasswordRequest r)
        {
            var header = Request.Headers.Authorization.ToString();
            var user = header.StartsWith("Bearer ") ? store.UserForToken(header["Bearer ".Length..]) : null;
            if (user == null) return Unauthorized();
            if (string.IsNullOrEmpty(r.CurrentPassword) || !store.Verify(user, r.CurrentPassword))
                return BadRequest("Current password is incorrect.");
            var error = PasswordPolicy.Validate(r.NewPassword);
            if (error != null) return BadRequest(error);
            store.SetPassword(user, r.NewPassword!);
            return NoContent();
        }
    }
}
