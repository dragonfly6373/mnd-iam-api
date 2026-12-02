package com.mnd.iam.domain.sso.repository;

import com.mnd.iam.common.logging.LogSafe;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.SqlParameterValue;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.util.StringUtils;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * The authorization store of the authorization server on {@code oauth2_authorization}, keeping no
 * token value at rest (E03-T01 OD1-A, CONTEXT §1). Replaces the library's
 * {@code JdbcOAuth2AuthorizationService}, which stores every value in plain text.
 *
 * <p>For the state, authorization code, access token, ID token, and refresh token, only the
 * {@link TokenDigester} digest is stored, next to the timestamps and metadata. {@link #findByToken}
 * digests the presented value and returns the authorization with that one token carrying the
 * presented value. Every other token of the returned authorization carries a placeholder,
 * <code>{digest}</code> followed by its Base64url digest, which no generated token can start with
 * (they are Base64url strings or JWTs). {@link #save} keeps the stored digest of a placeholder, so
 * an authorization that was loaded, changed (for example a token invalidated), and saved again
 * keeps its lookups. The library's providers only read the value of the token they looked up
 * (E03-T01 H2).
 *
 * <p>The device-authorization grant is disabled (OD2-A): an authorization with a device or user
 * code is refused.
 *
 * <p>Metadata and attributes are JSON written with the same Jackson 3 modules as the library's
 * JDBC service. Nothing here logs a token, a digest, or a principal's attributes.
 */
public final class DigestingAuthorizationService implements OAuth2AuthorizationService {

  static final String PLACEHOLDER_PREFIX = "{digest}";

  private static final Logger log = LoggerFactory.getLogger(DigestingAuthorizationService.class);
  private static final Logger audit = com.mnd.iam.common.logging.AuditLoggers.get("sso", "token");

  private static final OAuth2TokenType STATE = new OAuth2TokenType(OAuth2ParameterNames.STATE);
  private static final OAuth2TokenType CODE = new OAuth2TokenType(OAuth2ParameterNames.CODE);
  private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType(OidcParameterNames.ID_TOKEN);

  private static final String COLUMNS = "id, registered_client_id, principal_name, authorization_grant_type, "
      + "authorized_scopes, attributes, state_digest, "
      + "authorization_code_digest, authorization_code_issued_at, authorization_code_expires_at, authorization_code_metadata, "
      + "access_token_digest, access_token_issued_at, access_token_expires_at, access_token_metadata, "
      + "access_token_type, access_token_scopes, "
      + "oidc_id_token_digest, oidc_id_token_issued_at, oidc_id_token_expires_at, oidc_id_token_metadata, "
      + "refresh_token_digest, refresh_token_issued_at, refresh_token_expires_at, refresh_token_metadata";

  private static final String UPSERT = "INSERT INTO oauth2_authorization (" + COLUMNS + ") VALUES "
      + "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
      + "ON CONFLICT (id) DO UPDATE SET registered_client_id = EXCLUDED.registered_client_id, "
      + "principal_name = EXCLUDED.principal_name, authorization_grant_type = EXCLUDED.authorization_grant_type, "
      + "authorized_scopes = EXCLUDED.authorized_scopes, attributes = EXCLUDED.attributes, "
      + "state_digest = EXCLUDED.state_digest, "
      + "authorization_code_digest = EXCLUDED.authorization_code_digest, "
      + "authorization_code_issued_at = EXCLUDED.authorization_code_issued_at, "
      + "authorization_code_expires_at = EXCLUDED.authorization_code_expires_at, "
      + "authorization_code_metadata = EXCLUDED.authorization_code_metadata, "
      + "access_token_digest = EXCLUDED.access_token_digest, "
      + "access_token_issued_at = EXCLUDED.access_token_issued_at, "
      + "access_token_expires_at = EXCLUDED.access_token_expires_at, "
      + "access_token_metadata = EXCLUDED.access_token_metadata, "
      + "access_token_type = EXCLUDED.access_token_type, access_token_scopes = EXCLUDED.access_token_scopes, "
      + "oidc_id_token_digest = EXCLUDED.oidc_id_token_digest, "
      + "oidc_id_token_issued_at = EXCLUDED.oidc_id_token_issued_at, "
      + "oidc_id_token_expires_at = EXCLUDED.oidc_id_token_expires_at, "
      + "oidc_id_token_metadata = EXCLUDED.oidc_id_token_metadata, "
      + "refresh_token_digest = EXCLUDED.refresh_token_digest, "
      + "refresh_token_issued_at = EXCLUDED.refresh_token_issued_at, "
      + "refresh_token_expires_at = EXCLUDED.refresh_token_expires_at, "
      + "refresh_token_metadata = EXCLUDED.refresh_token_metadata";

  private static final String SELECT = "SELECT " + COLUMNS + " FROM oauth2_authorization WHERE ";

  private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {};

  private final JdbcOperations jdbc;
  private final RegisteredClientRepository clients;
  private final TokenDigester digester;
  private final JsonMapper json;

  public DigestingAuthorizationService(JdbcOperations jdbc, RegisteredClientRepository clients, TokenDigester digester) {
    this.jdbc = jdbc;
    this.clients = clients;
    this.digester = digester;
    ClassLoader loader = DigestingAuthorizationService.class.getClassLoader();
    this.json = JsonMapper.builder().addModules(SecurityJacksonModules.getModules(loader)).build();
  }

  @Override
  public void save(OAuth2Authorization authorization) {
    if (authorization.getToken(OAuth2UserCode.class) != null
        || authorization.getToken(OAuth2DeviceCode.class) != null) {
      log.warn("sso.authorization.save.rejected id={} reason=deviceFlowDisabled", LogSafe.id(authorization.getId()));
      throw new IllegalArgumentException("the device authorization grant is disabled");
    }
    List<SqlParameterValue> p = new ArrayList<>();
    p.add(text(authorization.getId()));
    p.add(text(authorization.getRegisteredClientId()));
    p.add(text(authorization.getPrincipalName()));
    p.add(text(authorization.getAuthorizationGrantType().getValue()));
    p.add(text(join(authorization.getAuthorizedScopes())));
    Map<String, Object> attributes = new HashMap<>(authorization.getAttributes());
    Object state = attributes.remove(OAuth2ParameterNames.STATE);
    p.add(text(write(attributes)));
    p.add(bytes(state instanceof String s && StringUtils.hasText(s) ? digestOf(s) : null));
    addToken(p, authorization.getToken(OAuth2AuthorizationCode.class));
    OAuth2Authorization.Token<OAuth2AccessToken> accessToken = authorization.getToken(OAuth2AccessToken.class);
    addToken(p, accessToken);
    p.add(text(accessToken == null ? null : accessToken.getToken().getTokenType().getValue()));
    p.add(text(accessToken == null ? null : join(accessToken.getToken().getScopes())));
    addToken(p, authorization.getToken(OidcIdToken.class));
    OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
    addToken(p, refreshToken);
    byte[] previousRefresh = storedRefreshDigest(authorization.getId());
    jdbc.update(UPSERT, p.toArray());
    boolean refreshRevoked = refreshToken != null && refreshToken.isInvalidated();
    boolean accessRevoked = accessToken != null && accessToken.isInvalidated();
    if (refreshRevoked || accessRevoked) {
      // The library marks tokens invalidated when a client revokes them (E03-T07) and on authorization-code replay.
      audit.info("sso.token.invalidated authorization={} registeredClientId={} refresh={} access={}",
          LogSafe.id(authorization.getId()), LogSafe.id(authorization.getRegisteredClientId()), refreshRevoked,
          accessRevoked);
    }
    recordRotation(authorization.getId(), previousRefresh,
        refreshToken == null ? null : digestOf(refreshToken.getToken().getTokenValue()));
    log.debug("sso.authorization.saved id={} registeredClientId={} grantType={}", LogSafe.id(authorization.getId()),
        LogSafe.id(authorization.getRegisteredClientId()), authorization.getAuthorizationGrantType().getValue());
  }

  @Override
  public void remove(OAuth2Authorization authorization) {
    int removed = jdbc.update("DELETE FROM oauth2_authorization WHERE id = ?", authorization.getId());
    log.info("sso.authorization.removed id={} registeredClientId={} removed={}", LogSafe.id(authorization.getId()),
        LogSafe.id(authorization.getRegisteredClientId()), removed);
  }

  @Override
  public @Nullable OAuth2Authorization findById(String id) {
    List<OAuth2Authorization> found = jdbc.query(SELECT + "id = ?", (rs, n) -> map(rs, null, null), id);
    log.debug("sso.authorization.find_by_id found={}", !found.isEmpty());
    return found.isEmpty() ? null : found.getFirst();
  }

  @Override
  public @Nullable OAuth2Authorization findByToken(String token, @Nullable OAuth2TokenType tokenType) {
    if (!StringUtils.hasText(token)) {
      return null;
    }
    String column = tokenType == null ? null : column(tokenType);
    if (tokenType != null && column == null) {
      // Device codes (disabled) and unknown types never match.
      log.debug("sso.authorization.find_by_token found=false tokenType={} reason=unsupportedType",
          LogSafe.id(tokenType.getValue()));
      return null;
    }
    byte[] digest = digester.digest(token);
    String filter = column != null
        ? column + " = ?"
        : "state_digest = ? OR authorization_code_digest = ? OR access_token_digest = ? "
            + "OR oidc_id_token_digest = ? OR refresh_token_digest = ?";
    Object[] args = column != null ? new Object[] {digest} : new Object[] {digest, digest, digest, digest, digest};
    List<OAuth2Authorization> found = jdbc.query(SELECT + filter, (rs, n) -> map(rs, digest, token), args);
    log.debug("sso.authorization.find_by_token found={} tokenType={}", !found.isEmpty(),
        tokenType == null ? "any" : tokenType.getValue());
    if (found.isEmpty() && (tokenType == null || OAuth2TokenType.REFRESH_TOKEN.equals(tokenType))) {
      revokeIfRotatedRefreshToken(digest);
    }
    return found.isEmpty() ? null : found.getFirst();
  }

  // ---- refresh-token reuse detection (E03-T04) ------------------------------------------------

  private byte @Nullable [] storedRefreshDigest(String authorizationId) {
    List<byte[]> stored = jdbc.query("SELECT refresh_token_digest FROM oauth2_authorization WHERE id = ?",
        (rs, n) -> rs.getBytes(1), authorizationId);
    return stored.isEmpty() ? null : stored.getFirst();
  }

  /** A refresh token that was replaced by this save is remembered, so its reuse can be recognised. */
  private void recordRotation(String authorizationId, byte @Nullable [] previous, byte @Nullable [] current) {
    if (previous == null || java.util.Arrays.equals(previous, current)) {
      return;
    }
    jdbc.update("INSERT INTO oauth2_refresh_token_rotated (token_digest, authorization_id) VALUES (?, ?) "
        + "ON CONFLICT (token_digest) DO NOTHING", previous, authorizationId);
    log.debug("sso.refresh_token.rotated authorization={}", LogSafe.id(authorizationId));
  }

  /**
   * A refresh token that is no longer current but was rotated out earlier is a reuse: either the
   * client or an attacker holds an old copy. The whole authorization (the token family) is revoked,
   * so the current refresh token stops working too, and the caller gets {@code invalid_grant}.
   */
  private void revokeIfRotatedRefreshToken(byte[] digest) {
    List<String> owners = jdbc.query("SELECT authorization_id FROM oauth2_refresh_token_rotated WHERE token_digest = ?",
        (rs, n) -> rs.getString(1), digest);
    if (owners.isEmpty()) {
      return;
    }
    String authorizationId = owners.getFirst();
    List<String> clients = jdbc.query("SELECT registered_client_id FROM oauth2_authorization WHERE id = ?",
        (rs, n) -> rs.getString(1), authorizationId);
    int removed = jdbc.update("DELETE FROM oauth2_authorization WHERE id = ?", authorizationId);
    log.warn("sso.refresh_token.reuse_detected authorization={} registeredClientId={} familyRevoked={}",
        LogSafe.id(authorizationId), clients.isEmpty() ? null : LogSafe.id(clients.getFirst()), removed > 0);
    audit.info("sso.refresh_token.family_revoked authorization={} reason=reuse", LogSafe.id(authorizationId));
  }

  private static @Nullable String column(OAuth2TokenType type) {
    if (STATE.equals(type)) {
      return "state_digest";
    }
    if (CODE.equals(type)) {
      return "authorization_code_digest";
    }
    if (OAuth2TokenType.ACCESS_TOKEN.equals(type)) {
      return "access_token_digest";
    }
    if (ID_TOKEN.equals(type)) {
      return "oidc_id_token_digest";
    }
    if (OAuth2TokenType.REFRESH_TOKEN.equals(type)) {
      return "refresh_token_digest";
    }
    // Device and user codes (disabled, OD2-A) and unknown types have no column.
    return null;
  }

  /**
   * Maps a row. The token whose stored digest equals {@code presentedDigest} gets
   * {@code presentedValue}; every other token gets its placeholder.
   */
  private OAuth2Authorization map(ResultSet rs, byte @Nullable [] presentedDigest, @Nullable String presentedValue)
      throws SQLException {
    String registeredClientId = rs.getString("registered_client_id");
    RegisteredClient client = clients.findById(registeredClientId);
    if (client == null) {
      log.error("sso.authorization.client_missing id={} registeredClientId={}", LogSafe.id(rs.getString("id")),
          LogSafe.id(registeredClientId));
      throw new DataRetrievalFailureException("The registered client of an authorization was not found");
    }
    OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(client)
        .id(rs.getString("id"))
        .principalName(rs.getString("principal_name"))
        .authorizationGrantType(new AuthorizationGrantType(rs.getString("authorization_grant_type")))
        .authorizedScopes(split(rs.getString("authorized_scopes")));
    Map<String, Object> attributes = read(rs.getString("attributes"));
    builder.attributes(attrs -> attrs.putAll(attributes));

    byte[] state = rs.getBytes("state_digest");
    if (state != null) {
      builder.attribute(OAuth2ParameterNames.STATE, value(state, presentedDigest, presentedValue));
    }
    byte[] code = rs.getBytes("authorization_code_digest");
    if (code != null) {
      Map<String, Object> metadata = read(rs.getString("authorization_code_metadata"));
      builder.token(new OAuth2AuthorizationCode(value(code, presentedDigest, presentedValue),
              instant(rs, "authorization_code_issued_at"), instant(rs, "authorization_code_expires_at")),
          m -> m.putAll(metadata));
    }
    byte[] access = rs.getBytes("access_token_digest");
    if (access != null) {
      String type = rs.getString("access_token_type");
      OAuth2AccessToken.TokenType tokenType;
      if (OAuth2AccessToken.TokenType.BEARER.getValue().equalsIgnoreCase(type)) {
        tokenType = OAuth2AccessToken.TokenType.BEARER;
      } else if (OAuth2AccessToken.TokenType.DPOP.getValue().equalsIgnoreCase(type)) {
        tokenType = OAuth2AccessToken.TokenType.DPOP;
      } else {
        log.error("sso.authorization.invalid_row id={} reason=accessTokenType", LogSafe.id(rs.getString("id")));
        throw new DataRetrievalFailureException("access_token_type must be Bearer or DPoP");
      }
      Map<String, Object> metadata = read(rs.getString("access_token_metadata"));
      builder.token(new OAuth2AccessToken(tokenType, value(access, presentedDigest, presentedValue),
              instant(rs, "access_token_issued_at"), instant(rs, "access_token_expires_at"),
              split(rs.getString("access_token_scopes"))),
          m -> m.putAll(metadata));
    }
    byte[] idToken = rs.getBytes("oidc_id_token_digest");
    if (idToken != null) {
      Map<String, Object> metadata = read(rs.getString("oidc_id_token_metadata"));
      @SuppressWarnings("unchecked")
      Map<String, Object> claims = metadata.get(OAuth2Authorization.Token.CLAIMS_METADATA_NAME) instanceof Map<?, ?> c
          ? (Map<String, Object>) c
          : Collections.emptyMap();
      builder.token(new OidcIdToken(value(idToken, presentedDigest, presentedValue),
              instant(rs, "oidc_id_token_issued_at"), instant(rs, "oidc_id_token_expires_at"), claims),
          m -> m.putAll(metadata));
    }
    byte[] refresh = rs.getBytes("refresh_token_digest");
    if (refresh != null) {
      Map<String, Object> metadata = read(rs.getString("refresh_token_metadata"));
      builder.token(new OAuth2RefreshToken(value(refresh, presentedDigest, presentedValue),
              instant(rs, "refresh_token_issued_at"), instant(rs, "refresh_token_expires_at")),
          m -> m.putAll(metadata));
    }
    return builder.build();
  }

  private static String value(byte[] stored, byte @Nullable [] presentedDigest, @Nullable String presentedValue) {
    if (presentedValue != null && TokenDigester.same(stored, presentedDigest)) {
      return presentedValue;
    }
    return PLACEHOLDER_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(stored);
  }

  /** The digest to store for a token value: the stored one for a placeholder, a new one otherwise. */
  private byte[] digestOf(String value) {
    if (value.startsWith(PLACEHOLDER_PREFIX)) {
      byte[] stored = Base64.getUrlDecoder().decode(value.substring(PLACEHOLDER_PREFIX.length()));
      if (stored.length != TokenDigester.DIGEST_BYTES) {
        throw new IllegalArgumentException("malformed digest placeholder");
      }
      return stored;
    }
    return digester.digest(value);
  }

  private <T extends OAuth2Token> void addToken(List<SqlParameterValue> p, OAuth2Authorization.@Nullable Token<T> token) {
    if (token == null) {
      p.add(bytes(null));
      p.add(timestamp(null));
      p.add(timestamp(null));
      p.add(text(null));
      return;
    }
    p.add(bytes(digestOf(token.getToken().getTokenValue())));
    p.add(timestamp(token.getToken().getIssuedAt()));
    p.add(timestamp(token.getToken().getExpiresAt()));
    p.add(text(write(token.getMetadata())));
  }

  private String write(Map<String, Object> data) {
    try {
      return json.writeValueAsString(data);
    } catch (RuntimeException e) {
      log.error("sso.authorization.serialize_failed reason={}", e.getClass().getSimpleName());
      throw new IllegalArgumentException("authorization data cannot be serialized", e);
    }
  }

  private Map<String, Object> read(@Nullable String data) {
    if (!StringUtils.hasText(data)) {
      return Collections.emptyMap();
    }
    try {
      return json.readValue(data, MAP);
    } catch (RuntimeException e) {
      log.error("sso.authorization.deserialize_failed reason={}", e.getClass().getSimpleName());
      throw new IllegalArgumentException("authorization data cannot be read", e);
    }
  }

  private static @Nullable Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp t = rs.getTimestamp(column);
    return t == null ? null : t.toInstant();
  }

  private static Set<String> split(@Nullable String value) {
    return value == null ? Collections.emptySet() : StringUtils.commaDelimitedListToSet(value);
  }

  private static @Nullable String join(@Nullable Set<String> values) {
    return values == null || values.isEmpty() ? null : StringUtils.collectionToDelimitedString(values, ",");
  }

  private static SqlParameterValue text(@Nullable String value) {
    return new SqlParameterValue(Types.VARCHAR, value);
  }

  private static SqlParameterValue bytes(byte @Nullable [] value) {
    return new SqlParameterValue(Types.BINARY, value);
  }

  private static SqlParameterValue timestamp(@Nullable Instant value) {
    return new SqlParameterValue(Types.TIMESTAMP_WITH_TIMEZONE, value == null ? null : value.atOffset(ZoneOffset.UTC));
  }
}
