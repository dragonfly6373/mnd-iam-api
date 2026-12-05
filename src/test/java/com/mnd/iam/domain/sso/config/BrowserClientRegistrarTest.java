package com.mnd.iam.domain.sso.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.service.BrowserClientContract;
import com.mnd.iam.testsupport.LogCapture;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.mock.env.MockEnvironment;

/** E07-T04: clients named in configuration are registered at startup; a refused one stops it. */
class BrowserClientRegistrarTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  private record Call(String id, String name, List<String> redirects, List<String> postLogout, List<String> scopes,
      boolean selfRegistration) {}

  private interface Registration {
    void register(String id, String name, List<String> redirects, List<String> postLogout, List<String> scopes,
        boolean selfRegistration);
  }

  private final List<String> selfRegistrationSets = new ArrayList<>();
  private final List<String> refreshSets = new ArrayList<>();
  private final List<String> refreshes = new ArrayList<>();

  private BrowserClientContract contract(Registration registration) {
    return new BrowserClientContract() {
      @Override
      public void registerBrowserClient(String actor, String id, String name, List<String> r, List<String> p,
          List<String> s, boolean self, boolean refresh) {
        registration.register(id, name, r, p, s, self);
        refreshes.add(id + "=" + refresh);
      }

      @Override
      public void setRefreshTokens(String actor, String id, boolean refresh) {
        refreshSets.add(id + "=" + refresh);
      }

      @Override
      public void setSelfRegistration(String actor, String id, boolean self) {
        selfRegistrationSets.add(id + "=" + self);
      }
    };
  }

  private final List<Call> calls = new ArrayList<>();

  private BrowserClientRegistrar registrar(MockEnvironment env, BrowserClientContract contract) {
    StaticListableBeanFactory beans = new StaticListableBeanFactory();
    beans.addBean("contract", contract);
    return new BrowserClientRegistrar(env, beans.getBeanProvider(BrowserClientContract.class));
  }

  private BrowserClientContract recording() {
    return contract((id, name, redirects, postLogout, scopes, self) -> calls.add(new Call(id, name, redirects, postLogout, scopes, self)));
  }

  @Test
  void everyConfiguredEntryIsRegisteredWithItsLists() {
    MockEnvironment env = new MockEnvironment()
        .withProperty("iam.clients.browser[0].client-id", "admin-app")
        .withProperty("iam.clients.browser[0].name", "Admin")
        .withProperty("iam.clients.browser[0].redirect-uris", "https://admin.example.com/auth/callback,https://admin2.example.com/cb")
        .withProperty("iam.clients.browser[0].post-logout-redirect-uris", "https://admin.example.com/")
        .withProperty("iam.clients.browser[0].scopes", "profile,email")
        .withProperty("iam.clients.browser[1].client-id", "market-app")
        .withProperty("iam.clients.browser[1].redirect-uris", "com.mnd.market://callback");

    registrar(env, recording()).afterSingletonsInstantiated();

    assertThat(calls).hasSize(2);
    assertThat(calls.get(0).redirects()).containsExactly("https://admin.example.com/auth/callback", "https://admin2.example.com/cb");
    assertThat(calls.get(0).scopes()).containsExactly("profile", "email");
    assertThat(calls.get(1).id()).isEqualTo("market-app");
    assertThat(calls.get(1).postLogout()).isEmpty();
  }

  @Test
  void nothingConfiguredDoesNothing() {
    registrar(new MockEnvironment(), recording()).afterSingletonsInstantiated();
    assertThat(calls).isEmpty();
  }

  @Test
  void anExistingClientIsLeftAsItIsAndIsNotAnError() {
    MockEnvironment env = new MockEnvironment().withProperty("iam.clients.browser[0].client-id", "admin-app")
        .withProperty("iam.clients.browser[0].redirect-uris", "https://admin.example.com/cb");
    BrowserClientContract exists = contract((id, name, r, p, s, self) -> {
      throw new ConflictException("A client with this id already exists");
    });

    registrar(env, exists).afterSingletonsInstantiated();
    assertThat(selfRegistrationSets).containsExactly("admin-app=false");
  }

  @Test
  void selfRegistrationIsOffUnlessConfiguredAndAppliesToAnExistingClient() {
    MockEnvironment env = new MockEnvironment()
        .withProperty("iam.clients.browser[0].client-id", "buyer-web")
        .withProperty("iam.clients.browser[0].redirect-uris", "https://shop.example.com/cb")
        .withProperty("iam.clients.browser[0].self-registration", "true")
        .withProperty("iam.clients.browser[1].client-id", "admin-app")
        .withProperty("iam.clients.browser[1].redirect-uris", "https://admin.example.com/cb");
    registrar(env, recording()).afterSingletonsInstantiated();
    assertThat(calls).extracting(Call::id, Call::selfRegistration).containsExactly(
        org.assertj.core.groups.Tuple.tuple("buyer-web", true), org.assertj.core.groups.Tuple.tuple("admin-app", false));

    BrowserClientContract exists = contract((id, name, r, p, s, self) -> {
      throw new ConflictException("A client with this id already exists");
    });
    selfRegistrationSets.clear();
    registrar(env, exists).afterSingletonsInstantiated();
    assertThat(selfRegistrationSets).containsExactly("buyer-web=true", "admin-app=false");
  }

  @Test
  void refreshTokensAreOffUnlessConfiguredAndApplyToAnExistingClient() {
    MockEnvironment env = new MockEnvironment()
        .withProperty("iam.clients.browser[0].client-id", "market-web")
        .withProperty("iam.clients.browser[0].redirect-uris", "https://shop.example.com/cb")
        .withProperty("iam.clients.browser[0].refresh-tokens", "true")
        .withProperty("iam.clients.browser[1].client-id", "admin-web")
        .withProperty("iam.clients.browser[1].redirect-uris", "https://admin.example.com/cb");
    registrar(env, recording()).afterSingletonsInstantiated();
    assertThat(refreshes).containsExactly("market-web=true", "admin-web=false");

    BrowserClientContract exists = contract((id, name, r, p, s, self) -> {
      throw new ConflictException("A client with this id already exists");
    });
    registrar(env, exists).afterSingletonsInstantiated();
    assertThat(refreshSets).containsExactly("market-web=true", "admin-web=false");
  }

  @Test
  void aRefusedEntryStopsStartupNamingTheEntryAndNeverTheUris() {
    MockEnvironment env = new MockEnvironment().withProperty("iam.clients.browser[0].client-id", "admin-app")
        .withProperty("iam.clients.browser[0].redirect-uris", "http://insecure.example.com/cb");
    BrowserClientContract refusing = contract((id, name, r, p, s, self) -> {
      throw new BadRequestException("client registration refused: redirect URI must use https");
    });

    assertThatThrownBy(() -> registrar(env, refusing).afterSingletonsInstantiated())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("iam.clients.browser");
    logs.assertLogged(Severity.CRITICAL, BrowserClientRegistrar.class.getName(), "sso.startup.failed problems=1");
  }
}
