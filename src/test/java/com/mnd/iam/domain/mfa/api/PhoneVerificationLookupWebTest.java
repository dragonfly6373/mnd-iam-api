package com.mnd.iam.domain.mfa.api;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.mnd.iam.common.exception.ApiExceptionHandler;
import com.mnd.iam.domain.mfa.dto.PhoneKind;
import com.mnd.iam.domain.mfa.service.PhoneVerificationContract;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** E04-T03 (rehearsal 7.3): the machine lookup rejects a body without its required fields. */
class PhoneVerificationLookupWebTest {

  private final PhoneVerificationContract phones = mock(PhoneVerificationContract.class);
  private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new PhoneVerificationController(phones))
      .setControllerAdvice(new ApiExceptionHandler()).build();

  private org.springframework.test.web.servlet.ResultActions lookup(String body) throws Exception {
    return mvc.perform(post("/system/phone-verification/lookup").contentType(MediaType.APPLICATION_JSON).content(body));
  }

  @Test
  void aWellFormedRequestWithNoMatchStillAnswersVerifiedFalse() throws Exception {
    when(phones.findVerified("ai-1", "0912345678", PhoneKind.ACCOUNT)).thenReturn(Optional.empty());
    lookup("{\"authIdentityId\":\"ai-1\",\"phoneNumber\":\"0912345678\",\"kind\":\"ACCOUNT\"}")
        .andExpect(status().isOk()).andExpect(jsonPath("$.data.verified").value(false));
  }

  @Test
  void wrongFieldNamesOrBlankValuesAreRejectedWith400AndNeverReachTheService() throws Exception {
    for (String body : new String[] {
        "{\"identityId\":\"ai-1\",\"phone\":\"0912345678\",\"type\":\"ACCOUNT\"}",
        "{\"authIdentityId\":\" \",\"phoneNumber\":\"0912345678\",\"kind\":\"ACCOUNT\"}",
        "{\"authIdentityId\":\"ai-1\",\"phoneNumber\":\"\",\"kind\":\"ACCOUNT\"}",
        "{\"authIdentityId\":\"ai-1\",\"phoneNumber\":\"0912345678\"}",
        "{}"}) {
      lookup(body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.errors[0].code").value("VALIDATION_ERROR"));
    }
    verify(phones, never()).findVerified(any(), any(), any());
  }
}
