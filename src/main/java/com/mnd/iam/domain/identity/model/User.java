package com.mnd.iam.domain.identity.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * A staff profile, created when an invitation is accepted (E02-T04). Its id equals the person's
 * auth identity id. Customers have no {@code user} row. Active emails are unique, case-sensitively
 * (source index), so lookups ignoring case can find more than one.
 */
@Entity
@Table(name = "\"user\"")
public class User extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "first_name", columnDefinition = "text")
  private String firstName;

  @Column(name = "last_name", columnDefinition = "text")
  private String lastName;

  @Column(nullable = false, columnDefinition = "text")
  private String email;

  @Column(name = "avatar_url", columnDefinition = "text")
  private String avatarUrl;

  @JdbcTypeCode(SqlTypes.JSON)
  private String metadata;

  protected User() {}

  public User(String authIdentityId, String email) {
    this.id = authIdentityId;
    this.email = email;
  }

  public String getId() {
    return id;
  }

  public String getEmail() {
    return email;
  }

  public String getFirstName() {
    return firstName;
  }

  public String getLastName() {
    return lastName;
  }

  public String getAvatarUrl() {
    return avatarUrl;
  }

  public String getMetadata() {
    return metadata;
  }

  /** Profile names, set only when a profile is created for a new identity (store-api ADR-039 OD4). */
  public void setNames(String firstName, String lastName) {
    this.firstName = firstName;
    this.lastName = lastName;
  }
}
