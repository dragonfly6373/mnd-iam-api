package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.InviteRbacRole;
import com.mnd.iam.domain.rbac.model.InviteRbacRoleId;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface InviteRbacRoleRepository extends JpaRepository<InviteRbacRole, InviteRbacRoleId> {

  List<InviteRbacRole> findAllById_InviteIdAndDeletedAtIsNull(String inviteId);
}
