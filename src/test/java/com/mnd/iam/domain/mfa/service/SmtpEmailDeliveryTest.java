package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

/** ADR-007: the SMTP adapter hands the code to the mail sender and never logs it or the address. */
class SmtpEmailDeliveryTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final JavaMailSender sender = mock(JavaMailSender.class);
  private final SmtpEmailDelivery delivery = new SmtpEmailDelivery(sender, "no-reply@example.test", 10);

  @Test
  void theMessageCarriesTheCodeFromTheConfiguredSender() throws Exception {
    delivery.send("person@example.test", "123456", "ver-1");

    ArgumentCaptor<SimpleMailMessage> sent = ArgumentCaptor.forClass(SimpleMailMessage.class);
    verify(sender).send(sent.capture());
    assertThat(sent.getValue().getFrom()).isEqualTo("no-reply@example.test");
    assertThat(sent.getValue().getTo()).containsExactly("person@example.test");
    assertThat(sent.getValue().getText()).contains("123456").contains("10 minutes");
  }

  @Test
  void aFailureIsUnavailableAndLogsNeitherTheCodeNorTheAddress() {
    doThrow(new MailSendException("535 bad credentials for person@example.test code 123456")).when(sender)
        .send(any(SimpleMailMessage.class));

    assertThatThrownBy(() -> delivery.send("person@example.test", "123456", "ver-1"))
        .isInstanceOf(OtpDeliveryUnavailableException.class);

    logs.assertLogged(Severity.WARNING, SmtpEmailDelivery.class.getName(), "mfa.email.delivery.failed adapter=smtp");
    logs.assertNotContains("123456", "person@example.test", "bad credentials");
  }
}
