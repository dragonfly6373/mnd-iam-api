package com.mnd.iam.domain.sso.dto;

import java.util.List;

/** Request and response bodies of the client-provisioning routes (E03-T06 operator route; user decision 2026-12-03, Q20). */
public final class MachineClientBodies {

  private MachineClientBodies() {}

  /** {@code POST /system/iam/clients/service}. */
  public record ServiceClient(String clientId, List<String> scopes) {}

  /** {@code POST /system/iam/clients/pos}. */
  public record PosClient(String clientId, String storeId) {}

  /** {@code POST /system/iam/clients/mini-app}. */
  public record MiniAppClient(String clientId) {}

  /** The answer for a Mini App client, which has no secret. */
  public record Registered(String clientId) {}
}
