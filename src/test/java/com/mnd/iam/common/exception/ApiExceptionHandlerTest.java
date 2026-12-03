package com.mnd.iam.common.exception;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

class ApiExceptionHandlerTest {

  private static final String LOGGER = ApiExceptionHandler.class.getName();
  private static final String SECRET = "sk_key1_SUPERSECRETVALUE";

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new ProbeController())
      .setControllerAdvice(new ApiExceptionHandler())
      .build();

  @RestController
  static class ProbeController {
    @GetMapping("/probe/conflict")
    String conflict() {
      throw new ConflictException("Role already exists");
    }

    @GetMapping("/probe/unavailable")
    String unavailable() {
      throw new ServiceUnavailableException("Store directory unavailable");
    }

    @GetMapping("/probe/crash")
    String crash() {
      throw new IllegalStateException("leaked " + SECRET);
    }

    @GetMapping("/probe/unauthorized")
    String unauthorized() {
      throw new UnauthorizedException("Invalid code");
    }

    @GetMapping("/probe/forbidden")
    String forbidden() {
      throw new ForbiddenException("Not allowed");
    }

    @GetMapping("/probe/stepup")
    String stepUp() {
      throw new ForbiddenException(com.mnd.iam.common.api.ApiErrorCode.STEP_UP_REQUIRED, "Proof required");
    }

    @GetMapping("/probe/notfound")
    String notFound() {
      throw new ResourceNotFoundException("No such thing");
    }

    @PostMapping(value = "/probe/body", consumes = MediaType.APPLICATION_JSON_VALUE)
    String body(@RequestBody java.util.Map<String, Object> body) {
      return "ok";
    }
  }

  @Test
  void clientRejectionsUseTheEnvelopeAndLogAtInfo() throws Exception {
    mvc.perform(get("/probe/conflict"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.data").value(nullValue()))
        .andExpect(jsonPath("$.errors", hasSize(1)))
        .andExpect(jsonPath("$.errors[0].code").value("DOMAIN_CONFLICT"))
        .andExpect(jsonPath("$.errors[0].message").value("Role already exists"))
        .andExpect(jsonPath("$.errors[0].field").doesNotExist());
    logs.assertLogged(Severity.INFO, LOGGER, "api.request.rejected status=409");
  }

  @Test
  void serverSideApiExceptionsLogAtWarning() throws Exception {
    mvc.perform(get("/probe/unavailable"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.errors[0].code").value("SERVICE_UNAVAILABLE"));
    logs.assertLogged(Severity.WARNING, LOGGER, "api.request.failed status=503");
  }

  @Test
  void unexpectedErrorsLogAtErrorAndHideDetailsFromTheClient() throws Exception {
    mvc.perform(get("/probe/crash"))
        .andExpect(status().isInternalServerError())
        .andExpect(jsonPath("$.errors[0].code").value("INTERNAL_ERROR"))
        .andExpect(jsonPath("$.errors[0].message").value(ApiExceptionHandler.INTERNAL_ERROR_MESSAGE))
        .andExpect(content().string(Matchers.not(Matchers.containsString(SECRET))));
    logs.assertLogged(Severity.ERROR, LOGGER, "api.request.error status=500");
  }

  @Test
  void eachClientStatusHasItsOwnCode() throws Exception {
    mvc.perform(get("/probe/unauthorized")).andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.errors[0].code").value("UNAUTHORIZED"));
    mvc.perform(get("/probe/forbidden")).andExpect(status().isForbidden())
        .andExpect(jsonPath("$.errors[0].code").value("FORBIDDEN"));
    mvc.perform(get("/probe/stepup")).andExpect(status().isForbidden())
        .andExpect(jsonPath("$.errors[0].code").value("STEP_UP_REQUIRED"));
    mvc.perform(get("/probe/notfound")).andExpect(status().isNotFound())
        .andExpect(jsonPath("$.errors[0].code").value("VALIDATION_ERROR"));
    mvc.perform(get("/probe/conflict")).andExpect(jsonPath("$.errors[0].code").value("DOMAIN_CONFLICT"));
    mvc.perform(get("/probe/unavailable")).andExpect(jsonPath("$.errors[0].code").value("SERVICE_UNAVAILABLE"));
    mvc.perform(get("/probe/crash")).andExpect(jsonPath("$.errors[0].code").value("INTERNAL_ERROR"));
  }

  @Test
  void malformedBodiesAreValidationErrors() throws Exception {
    mvc.perform(post("/probe/body").contentType(MediaType.APPLICATION_JSON).content("{not json"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.errors[0].code").value("VALIDATION_ERROR"));
    logs.assertLogged(Severity.INFO, LOGGER, "api.request.rejected status=400");
    logs.assertNotContains("{not json");
  }
}
