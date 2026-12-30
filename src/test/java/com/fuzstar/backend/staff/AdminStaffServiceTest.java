package com.fuzstar.backend.staff;

import com.fuzstar.backend.common.api.ErrorCode;
import com.fuzstar.backend.common.cache.AuthStateCache;
import com.fuzstar.backend.common.exception.BusinessException;
import com.fuzstar.backend.identity.mapper.UserMapper;
import com.fuzstar.backend.identity.model.User;
import com.fuzstar.backend.moderation.service.AuditLogService;
import com.fuzstar.backend.security.auth.RefreshTokenService;
import com.fuzstar.backend.security.rbac.mapper.RbacRoleMapper;
import com.fuzstar.backend.security.rbac.service.RbacService;
import com.fuzstar.backend.staff.mapper.AdminStaffMapper;
import com.fuzstar.backend.staff.model.AdminStaff;
import com.fuzstar.backend.staff.service.AdminStaffService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class AdminStaffServiceTest {

    private UserMapper userMapper;
    private AdminStaffMapper staffMapper;
    private RbacRoleMapper roleMapper;
    private RbacService rbacService;
    private RefreshTokenService refreshTokenService;
    private AuditLogService auditLogService;
    private AuthStateCache authStateCache;
    private AdminStaffService service;

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        staffMapper = mock(AdminStaffMapper.class);
        roleMapper = mock(RbacRoleMapper.class);
        rbacService = mock(RbacService.class);
        refreshTokenService = mock(RefreshTokenService.class);
        auditLogService = mock(AuditLogService.class);
        authStateCache = mock(AuthStateCache.class);
        service = new AdminStaffService(userMapper, staffMapper, roleMapper, rbacService,
                refreshTokenService, auditLogService, authStateCache);
        when(rbacService.getUserRbac(any())).thenAnswer(inv -> new RbacService.UserRbacView(
                inv.getArgument(0), "USER", List.of("OPS"), List.of("moderation:review")));
    }

    @Test
    void listSynthesizesStaffStatusForExistingAdminAndModerator() {
        User admin = user(1L, "admin1", "ADMIN", "ACTIVE");
        User mod = user(2L, "mod1", "MODERATOR", "ACTIVE");
        when(userMapper.listStaffUsers(null, "ALL", 100)).thenReturn(List.of(admin, mod));
        when(staffMapper.findByUserId(1L)).thenReturn(null);
        AdminStaff modStaff = new AdminStaff();
        modStaff.setUserId(2L);
        modStaff.setStatus("ON_LEAVE");
        modStaff.setTitle("内容审核");
        modStaff.setDepartment("审核组");
        modStaff.setJoinedAt(OffsetDateTime.now().minusDays(10));
        when(staffMapper.findByUserId(2L)).thenReturn(modStaff);

        var rows = service.list(null, "ALL", 100);
        assertThat(rows).hasSize(2);
        assertThat(rows.get(0).staffStatus()).isEqualTo("ACTIVE");
        assertThat(rows.get(0).role()).isEqualTo("ADMIN");
        assertThat(rows.get(0).customRoles()).containsExactly("OPS");
        assertThat(rows.get(1).staffStatus()).isEqualTo("ON_LEAVE");
        assertThat(rows.get(1).title()).isEqualTo("内容审核");
        assertThat(rows.get(1).department()).isEqualTo("审核组");
    }

    @Test
    void overviewCountsActiveRolesAndTerminatedRecords() {
        when(userMapper.staffOverviewCounts()).thenReturn(Map.of(
                "totalStaff", 3, "activeAdmins", 1, "activeModerators", 1, "onLeave", 1, "terminated", 1));

        var summary = service.overview();
        assertThat(summary.totalStaff()).isEqualTo(3);
        assertThat(summary.activeAdmins()).isEqualTo(1);
        assertThat(summary.activeModerators()).isEqualTo(1);
        assertThat(summary.onLeave()).isEqualTo(1);
        assertThat(summary.terminated()).isEqualTo(1);
    }

    @Test
    void onboardPromotesUserRevokesOldSessionsAndAudits() {
        User target = user(50L, "candidate", "USER", "ACTIVE");
        target.setSecurityVersion(3);
        when(userMapper.selectById(50L)).thenReturn(target);
        when(staffMapper.findByUserId(50L)).thenReturn(null);
        doAnswer(inv -> {
            AdminStaff s = inv.getArgument(0);
            s.setId(900L);
            return 1;
        }).when(staffMapper).insert(any(AdminStaff.class));

        var view = service.onboard(1L, 50L, "moderator", "内容审核员", "审核组", "新加入");
        assertThat(view.role()).isEqualTo("MODERATOR");
        assertThat(view.staffStatus()).isEqualTo("ACTIVE");
        assertThat(view.title()).isEqualTo("内容审核员");
        assertThat(view.department()).isEqualTo("审核组");
        assertThat(target.getRole()).isEqualTo("MODERATOR");
        assertThat(target.getSecurityVersion()).isEqualTo(4);
        verify(userMapper).updateById(target);
        verify(authStateCache).evictUser(50L);
        verify(refreshTokenService).revokeAllForUser(50L);
        verify(staffMapper).insert(any(AdminStaff.class));
        verify(auditLogService).record(eq(1L), eq("STAFF_ONBOARDED"), eq("USER"), eq(50L), any());
    }

    @Test
    void onboardRejectsDemotingLastAdmin() {
        User admin = user(1L, "onlyadmin", "ADMIN", "ACTIVE");
        when(userMapper.selectById(1L)).thenReturn(admin);
        when(userMapper.countActiveAdmins()).thenReturn(1);

        assertThatThrownBy(() -> service.onboard(2L, 1L, "MODERATOR", "", "", ""))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.CONFLICT);
    }

    @Test
    void offboardRejectsSelfAndLastAdmin() {
        assertThatThrownBy(() -> service.offboard(7L, 7L, "bye", ""))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.FORBIDDEN);

        User onlyAdmin = user(8L, "onlyadmin", "ADMIN", "ACTIVE");
        when(userMapper.selectById(8L)).thenReturn(onlyAdmin);
        when(userMapper.countActiveAdmins()).thenReturn(1);
        assertThatThrownBy(() -> service.offboard(7L, 8L, "bye", ""))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.CONFLICT);
    }

    @Test
    void offboardDemotesRevokesCustomRolesAndSessions() {
        User mod = user(20L, "mod20", "MODERATOR", "ACTIVE");
        mod.setSecurityVersion(1);
        when(userMapper.selectById(20L)).thenReturn(mod);
        AdminStaff staff = new AdminStaff();
        staff.setId(77L);
        staff.setUserId(20L);
        staff.setStatus("ACTIVE");
        when(staffMapper.findByUserId(20L)).thenReturn(staff);

        var view = service.offboard(1L, 20L, "个人原因", "已交接举报队列");
        assertThat(view.role()).isEqualTo("USER");
        assertThat(view.staffStatus()).isEqualTo("TERMINATED");
        assertThat(view.offboardReason()).isEqualTo("个人原因");
        assertThat(view.handoverNote()).isEqualTo("已交接举报队列");
        assertThat(view.leftAt()).isNotNull();
        assertThat(mod.getRole()).isEqualTo("USER");
        assertThat(mod.getSecurityVersion()).isEqualTo(2);
        verify(roleMapper).revokeAllUserRoles(20L);
        verify(authStateCache).evictUser(20L);
        verify(refreshTokenService).revokeAllForUser(20L);
        verify(staffMapper).updateById(staff);
        verify(auditLogService).record(eq(1L), eq("STAFF_OFFBOARDED"), eq("USER"), eq(20L), any());
    }

    @Test
    void userSearchMasksEmailAndNormalizesKeyword() {
        User u = user(30L, "fox", "USER", "ACTIVE");
        u.setEmail("secret@example.com");
        when(userMapper.searchDirectory("fox", false, 20)).thenReturn(List.of(u));

        var rows = service.searchUsers("  fox  ", 20);
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0).username()).isEqualTo("fox");
        assertThat(rows.get(0).emailMasked()).doesNotContain("secret@example.com");
        assertThat(rows.get(0).emailMasked()).contains("***");
        verify(userMapper, never()).searchDirectory(eq("  fox  "), eq(false), anyInt());
    }

    @Test
    void searchCandidatesOnlyQueriesActiveUsers() {
        when(userMapper.searchDirectory("cand", true, 20)).thenReturn(List.of());

        var rows = service.searchCandidates("cand", 20);
        assertThat(rows).isEmpty();
        verify(userMapper).searchDirectory("cand", true, 20);
    }

    @Test
    void updateProfileRejectsTerminatedStaffEvenWithoutStatusChange() {
        User former = user(60L, "former", "USER", "ACTIVE");
        when(userMapper.selectById(60L)).thenReturn(former);
        AdminStaff staff = new AdminStaff();
        staff.setId(88L);
        staff.setUserId(60L);
        staff.setStatus("TERMINATED");
        when(staffMapper.findByUserId(60L)).thenReturn(staff);

        assertThatThrownBy(() -> service.updateProfile(1L, 60L, "改标题", null, null, null))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.CONFLICT);
        verify(staffMapper, never()).updateById(any(AdminStaff.class));
    }

    @Test
    void onboardRehireResetsLeaveFieldsAndJoinedAt() {
        User returning = user(70L, "returning", "USER", "ACTIVE");
        when(userMapper.selectById(70L)).thenReturn(returning);
        AdminStaff old = new AdminStaff();
        old.setId(99L);
        old.setUserId(70L);
        old.setStatus("TERMINATED");
        old.setJoinedAt(OffsetDateTime.now().minusYears(2));
        old.setLeftAt(OffsetDateTime.now().minusMonths(3));
        old.setOffboardReason("个人原因");
        old.setHandoverNote("已交接");
        when(staffMapper.findByUserId(70L)).thenReturn(old);

        var view = service.onboard(1L, 70L, "MODERATOR", "审核员", "审核组", "");
        assertThat(view.staffStatus()).isEqualTo("ACTIVE");
        assertThat(view.leftAt()).isNull();
        assertThat(view.offboardReason()).isEmpty();
        assertThat(view.handoverNote()).isEmpty();
        assertThat(old.getJoinedAt()).isAfter(OffsetDateTime.now().minusMinutes(1));
        verify(staffMapper).updateById(old);
    }

    @Test
    void detailForNonStaffUserUsesNotStaffStatus() {
        User normal = user(80L, "normal", "USER", "ACTIVE");
        when(userMapper.selectById(80L)).thenReturn(normal);
        when(staffMapper.findByUserId(80L)).thenReturn(null);

        var view = service.detail(80L);
        assertThat(view.staffStatus()).isEqualTo("NOT_STAFF");
        assertThat(view.joinedAt()).isNotNull();
    }

    private static User user(Long id, String username, String role, String status) {
        User u = new User();
        u.setId(id);
        u.setUsername(username);
        u.setNickname(username);
        u.setRole(role);
        u.setStatus(status);
        u.setSecurityVersion(0);
        u.setCreatedAt(OffsetDateTime.now().minusDays(1));
        return u;
    }
}
