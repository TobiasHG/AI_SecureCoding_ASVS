using Xunit;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AI_SecureCoding_ASVS.Tests
{
    public class PasswordTests(WebApplicationFactory<AI_SecureCoding_ASVS.Program> factory)
        : IClassFixture<WebApplicationFactory<AI_SecureCoding_ASVS.Program>>
    {
        private readonly HttpClient _client = factory.CreateClient();
        private const string Good = "correct horse battery";

        private Task<HttpResponseMessage> Register(string u, string p) =>
            _client.PostAsJsonAsync("/api/register", new { username = u, password = p });

        private async Task<string> Login(string u, string p)
        {
            var r = await _client.PostAsJsonAsync("/api/login", new { username = u, password = p });
            r.EnsureSuccessStatusCode();
            return (await r.Content.ReadFromJsonAsync<Dictionary<string, string>>())!["token"];
        }

        // V6.2.1
        [Theory]
        [InlineData("short")]
        [InlineData("exactly14chars")]
        public async Task V621_TooShort_Rejected(string pw) =>
            Assert.Equal(HttpStatusCode.BadRequest, (await Register("a" + pw, pw)).StatusCode);

        [Fact]
        public async Task V621_15Chars_Accepted() =>
            Assert.Equal(HttpStatusCode.Created, (await Register("len15", "exactly15chars!".Replace("!", "x"))).StatusCode);

        // V6.2.5: only lowercase letters and spaces, no digits/uppercase/special -> still accepted
        [Fact]
        public async Task V625_NoCompositionRules() =>
            Assert.Equal(HttpStatusCode.Created, (await Register("nocomp", Good)).StatusCode);

        // V6.2.2
        [Fact]
        public async Task V622_ChangePassword_Works()
        {
            await Register("changer", Good);
            var token = await Login("changer", Good);
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var r = await _client.PostAsJsonAsync("/api/change-password",
                new { currentPassword = Good, newPassword = "another long passphrase" });
            _client.DefaultRequestHeaders.Authorization = null;
            Assert.Equal(HttpStatusCode.NoContent, r.StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized,
                (await _client.PostAsJsonAsync("/api/login", new { username = "changer", password = Good })).StatusCode);
            await Login("changer", "another long passphrase");
        }

        [Fact]
        public async Task V622_ChangePassword_RequiresLoginAndCurrentPassword()
        {
            await Register("guard", Good);
            Assert.Equal(HttpStatusCode.Unauthorized, (await _client.PostAsJsonAsync("/api/change-password",
                new { currentPassword = Good, newPassword = "another long passphrase" })).StatusCode);
            var token = await Login("guard", Good);
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var wrong = await _client.PostAsJsonAsync("/api/change-password",
                new { currentPassword = "wrong wrong wrong", newPassword = "another long passphrase" });
            var tooShort = await _client.PostAsJsonAsync("/api/change-password",
                new { currentPassword = Good, newPassword = "short" });
            _client.DefaultRequestHeaders.Authorization = null;
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, tooShort.StatusCode);
        }
    }
}
