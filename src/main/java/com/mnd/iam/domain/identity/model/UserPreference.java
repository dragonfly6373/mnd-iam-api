package com.mnd.iam.domain.identity.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * One JSON preference value per active {@code (user_id, key)}. {@code user_id} has no foreign key
 * (schema SAD §2): the service rejects writes for a missing or deleted user.
 */
@Entity
@Table(name = "user_preference")
public class UserPreference extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "user_id", nullable = false, columnDefinition = "text")
  private String userId;

  @Column(name = "\"key\"", nullable = false, columnDefinition = "text")
  private String key;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "\"value\"", nullable = false)
  private String value;

  protected UserPreference() {}

  public UserPreference(String id, String userId, String key, String value) {
    this.id = id;
    this.userId = userId;
    this.key = key;
    this.value = value;
  }

  public String getId() {
    return id;
  }

  public String getUserId() {
    return userId;
  }

  public String getKey() {
    return key;
  }

  public String getValue() {
    return value;
  }

  public void setValue(String value) {
    this.value = value;
  }
}
