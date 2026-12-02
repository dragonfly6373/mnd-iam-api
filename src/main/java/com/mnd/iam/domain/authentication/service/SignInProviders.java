package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.SignInProvider;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Service;

/** The upstream providers offered on the sign-in page (E03-T03): the configured client registrations. */
@Service
public class SignInProviders {

  private final ObjectProvider<ClientRegistrationRepository> registrations;

  public SignInProviders(ObjectProvider<ClientRegistrationRepository> registrations) {
    this.registrations = registrations;
  }

  /** Every configured provider, in configuration order; empty when none is configured. */
  public List<SignInProvider> list() {
    List<SignInProvider> providers = new ArrayList<>();
    ClientRegistrationRepository repository = registrations.getIfAvailable();
    if (repository instanceof Iterable<?> all) {
      for (Object item : all) {
        ClientRegistration registration = (ClientRegistration) item;
        String name = registration.getClientName() == null || registration.getClientName().isBlank()
            ? registration.getRegistrationId() : registration.getClientName();
        providers.add(new SignInProvider(registration.getRegistrationId(), name));
      }
    }
    return providers;
  }
}
