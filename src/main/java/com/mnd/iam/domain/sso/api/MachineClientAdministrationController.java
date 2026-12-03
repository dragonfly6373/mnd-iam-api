package com.mnd.iam.domain.sso.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.sso.dto.MachineClientBodies;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import com.mnd.iam.domain.sso.service.MachineClientAdministrationContract;
import java.util.HashSet;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * The restricted platform route for client credentials (user decision 2026-12-03, Q20): service, POS, and Mini App
 * clients, and secret rotation. Person tokens only; permission {@code platform.iam.clients.manage} and a step-up proof in
 * {@code X-Step-Up-Token}. A secret is in the response once and nowhere else.
 */
@RestController
public class MachineClientAdministrationController {

  static final String STEP_UP_HEADER = "X-Step-Up-Token";

  private final MachineClientAdministrationContract clients;

  MachineClientAdministrationController(MachineClientAdministrationContract clients) {
    this.clients = clients;
  }

  @PostMapping("/system/iam/clients/service")
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<MachineClientCredentials> service(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) MachineClientBodies.ServiceClient body,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    require(body != null && body.scopes() != null);
    return ApiResponse.success(
        clients.registerServiceClient(token.getSubject(), body.clientId(), new HashSet<>(body.scopes()), stepUp));
  }

  @PostMapping("/system/iam/clients/pos")
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<MachineClientCredentials> pos(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) MachineClientBodies.PosClient body,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    require(body != null);
    return ApiResponse.success(clients.registerPosClient(token.getSubject(), body.clientId(), body.storeId(), stepUp));
  }

  @PostMapping("/system/iam/clients/mini-app")
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<MachineClientBodies.Registered> miniApp(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) MachineClientBodies.MiniAppClient body,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    require(body != null);
    clients.registerMiniAppClient(token.getSubject(), body.clientId(), stepUp);
    return ApiResponse.success(new MachineClientBodies.Registered(body.clientId()));
  }

  @PostMapping("/system/iam/clients/{clientId}/secret")
  public ApiResponse<MachineClientCredentials> rotate(@AuthenticationPrincipal Jwt token, @PathVariable String clientId,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    return ApiResponse.success(clients.rotateSecret(token.getSubject(), clientId, stepUp));
  }

  private static void require(boolean present) {
    if (!present) {
      throw new BadRequestException("A request body is required");
    }
  }
}
