# OIDC Authentication Setup

Arphaus Scanner supports OpenID Connect (OIDC) authentication with providers like Authentik, PocketID, Keycloak, Auth0, etc.

## Configuration

Set the following environment variables to enable OIDC:

### Required Variables

```bash
# Enable OIDC
OIDC_ENABLED=true

# OIDC Provider Configuration
OIDC_CLIENT_ID=your-client-id
OIDC_CLIENT_SECRET=your-client-secret
OIDC_DISCOVERY_URL=https://your-oidc-provider/.well-known/openid-configuration
```

### Example Configurations

#### Authentik

```bash
OIDC_ENABLED=true
OIDC_CLIENT_ID=arphaus-scanner
OIDC_CLIENT_SECRET=your-secret-here
OIDC_DISCOVERY_URL=https://auth.example.com/application/o/arphaus-scanner/.well-known/openid-configuration
```

**Authentik Setup:**
1. Create a new OAuth2/OpenID Provider
2. Set Redirect URIs: `http://localhost:5001/callback` (or your production URL)
3. Select scopes: `openid`, `email`, `profile`
4. Create an Application and link it to the provider
5. Copy the Client ID and Client Secret

#### Keycloak

```bash
OIDC_ENABLED=true
OIDC_CLIENT_ID=arphaus-scanner
OIDC_CLIENT_SECRET=your-secret-here
OIDC_DISCOVERY_URL=https://keycloak.example.com/realms/your-realm/.well-known/openid-configuration
```

**Keycloak Setup:**
1. Create a new Client
2. Set Access Type to "confidential"
3. Add Valid Redirect URIs: `http://localhost:5001/callback`
4. Enable "Standard Flow" and "Direct Access Grants"
5. Copy Client ID and Secret from Credentials tab

#### Auth0

```bash
OIDC_ENABLED=true
OIDC_CLIENT_ID=your-auth0-client-id
OIDC_CLIENT_SECRET=your-auth0-client-secret
OIDC_DISCOVERY_URL=https://your-tenant.auth0.com/.well-known/openid-configuration
```

## Running with OIDC

### Docker Compose

Update your `docker-compose.yml`:

```yaml
services:
  arphaus-scanner:
    environment:
      - SECRET_KEY=${SECRET_KEY}
      - OIDC_ENABLED=true
      - OIDC_CLIENT_ID=${OIDC_CLIENT_ID}
      - OIDC_CLIENT_SECRET=${OIDC_CLIENT_SECRET}
      - OIDC_DISCOVERY_URL=${OIDC_DISCOVERY_URL}
```

Then create a `.env` file:

```bash
SECRET_KEY=your-random-secret-key
OIDC_ENABLED=true
OIDC_CLIENT_ID=arphaus-scanner
OIDC_CLIENT_SECRET=your-secret-here
OIDC_DISCOVERY_URL=https://auth.example.com/.well-known/openid-configuration
```

### Manual Setup

```bash
export OIDC_ENABLED=true
export OIDC_CLIENT_ID=arphaus-scanner
export OIDC_CLIENT_SECRET=your-secret-here
export OIDC_DISCOVERY_URL=https://auth.example.com/.well-known/openid-configuration

sudo -E uv run app.py
```

(The `-E` flag preserves environment variables when using sudo)

## User Provisioning

- OIDC users are automatically created on first login
- Users are identified by their OIDC `sub` (subject) claim
- Username is derived from `preferred_username`, `name`, or `email` claims
- All OIDC users are created as admins by default
- Users can use both local and OIDC authentication simultaneously

## Callback URL

Your OIDC provider must allow the following callback URL:

- Development: `http://localhost:5001/callback`
- Production: `https://your-domain.com/callback`

## Testing

1. Set the environment variables
2. Start the application
3. Navigate to the login page
4. You should see a "Sign in with OIDC" button
5. Click it to be redirected to your OIDC provider
6. After successful authentication, you'll be redirected back and logged in

## Troubleshooting

### OIDC button not showing

- Check that `OIDC_ENABLED=true` is set
- Verify environment variables are loaded
- Check application logs for configuration errors

### Authentication fails

- Verify the Discovery URL is correct (should return JSON)
- Check Client ID and Secret match your provider
- Ensure callback URL is registered in your OIDC provider
- Check application logs for detailed error messages

### User creation fails

- Check database permissions
- Verify OIDC provider returns `sub` claim
- Check application logs for SQL errors

## Security Notes

- Always use HTTPS in production
- Keep `OIDC_CLIENT_SECRET` secure
- Use a strong, random `SECRET_KEY`
- Consider implementing user role management if needed
- Review OIDC provider security settings
