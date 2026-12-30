package com.fuzstar.backend.staff.service;

import com.fuzstar.backend.common.api.ErrorCode;
import com.fuzstar.backend.common.cache.AuthStateCache;
import com.fuzstar.backend.common.exception.BusinessException;
import com.fuzstar.backend.common.security.PiiProtectionService;
import com.fuzstar.backend.identity.mapper.UserMapper;
import com.fuzstar.backend.identity.model.User;
import com.fuzstar.backend.moderation.service.AuditLogService;
import com.fuzstar.backend.security.auth.RefreshTokenService;
import com.fuzstar.backend.security.rbac.mapper.RbacRoleMapper;
import com.fuzstar.backend.security.rbac.model.RbacRole;
import com.fuzstar.backend.security.rbac.service.RbacService;
import com.fuzstar.backend.staff.mapper.AdminStaffMapper;
import com.fuzstar.backend.staff.model.AdminStaff;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Mini ERP directory for administrators and moderators: roster, onboarding, offboarding,
 * and staff profile metadata. System role changes invalidate the target user's sessions so
 * an old JWT carrying an ADMIN/MODERATOR role claim cannot keep working.
 */
@Service
public class AdminStaffService {

    private static final Set<String> STAFF_ROLES = Set.of("ADMIN", "MODERATOR");
    private static final Set<String> ALL_ROLES = Set.of("ADMIN", "MODERATOR", "USER");
    private static final Set<String> FILTER_STATUSES = Set.of("ALL", "ACTIVE", "ON_LEAVE", "TERMINATED");
    private static final int MAX_LIST_LIMIT = 200;
    private static final int MAX_SEARCH_LIMIT = 50;

    private final UserMapper userMapper;
    private final AdminStaffMapper staffMapper;
    private final RbacRoleMapper roleMapper;
    private final RbacService rbacService;
    private final RefreshTokenService refreshTokenService;
    private final AuditLogService auditLogService;
    private final AuthStateCache authStateCache;

    public AdminStaffService(UserMapper userMapper,
                             AdminStaffMapper staffMapper,
                             RbacRoleMapper roleMapper,
                             RbacService rbacService,
                             RefreshTokenService refreshTokenService,
                             AuditLogService auditLogService,
                             AuthStateCache authStateCache) {
        this.userMapper = userMapper;
        this.staffMapper = staffMapper;
        this.roleMapper = roleMapper;
        this.rbacService = rbacService;
        this.refreshTokenService = refreshTokenService;
        this.auditLogService = auditLogService;
        this.authStateCache = authStateCache;
    }

    public List<StaffView> list(String keyword, String status, int limit) {
        String kw = normalizeKeyword(keyword);
        String filter = normalizeFilterStatus(status);
        int size = Math.max(1, Math.min(limit, MAX_LIST_LIMIT));
        List<User> users = userMapper.listStaffUsers(kw, filter, size);
        List<StaffView> out = new ArrayList<>();
        if (users == null) return out;
        for (User u : users) {
            outputSafe(out, u, staffMapper.findByUserId(u.getId()));
        }
        return out;
    }

    public StaffOverview overview() {
        Map<String, Object> counts = userMapper.staffOverviewCounts();
        return new StaffOverview(
                countOf(counts, "totalStaff"),
                countOf(counts, "activeAdmins"),
                countOf(counts, "activeModerators"),
                countOf(counts, "onLeave"),
                countOf(counts, "terminated"));
    }

    public List<UserDirectoryView> searchUsers(String keyword, int limit) {
        return searchDirectory(keyword, limit, false);
    }

    public List<UserDirectoryView> searchCandidates(String keyword, int limit) {
        return searchDirectory(keyword, limit, true);
    }

    private List<UserDirectoryView> searchDirectory(String keyword, int limit, boolean activeOnly) {
        String kw = normalizeKeyword(keyword);
        int size = Math.max(1, Math.min(limit, MAX_SEARCH_LIMIT));
        List<User> users = userMapper.searchDirectory(kw, activeOnly, size);
        List<UserDirectoryView> out = new ArrayList<>();
        if (users == null) return out;
        for (User u : users) {
            AdminStaff s = staffMapper.findByUserId(u.getId());
            out.add(new UserDirectoryView(
                    u.getId(), u.getUsername(), u.getNickname(), roleOf(u), u.getStatus(),
                    effectiveStatus(u, s), s == null ? "" : nonNull(s.getTitle()),
                    s == null ? "" : nonNull(s.getDepartment()),
                    PiiProtectionService.maskEmail(u.getEmail()), u.getAvatarMediaId(),
                    u.getLastLoginAt(), u.getCreatedAt()));
        }
        return out;
    }

    public StaffView detail(Long userId) {
        User u = requireUser(userId);
        return toView(u, staffMapper.findByUserId(userId));
    }

    @Transactional
    public StaffView onboard(Long actorId, Long userId, String rawRole, String title, String department, String note) {
        if (userId == null) throw new BusinessException(ErrorCode.VALIDATION_FAILED, "请选择要入职的用户");
        String newRole = requireStaffRole(rawRole);
        User u = requireUser(userId);
        if (!"ACTIVE".equalsIgnoreCase(nonNull(u.getStatus()))) {
            throw new BusinessException(ErrorCode.CONFLICT, "仅状态正常的用户可办理入职");
        }
        String currentRole = roleOf(u);
        if ("ADMIN".equals(currentRole) && !"ADMIN".equals(newRole) && userMapper.countActiveAdmins() <= 1) {
            throw new BusinessException(ErrorCode.CONFLICT, "至少需要保留一名在职管理员");
        }
        OffsetDateTime now = OffsetDateTime.now();
        String oldRole = currentRole;
        u.setRole(newRole);
        bumpSecurityVersion(u);
        u.setUpdatedAt(now);
        userMapper.updateById(u);
        invalidateSessions(u.getId());

        AdminStaff staff = staffMapper.findByUserId(userId);
        boolean isNew = staff == null;
        boolean wasTerminated = staff != null && "TERMINATED".equalsIgnoreCase(staff.getStatus());
        if (isNew) {
            staff = new AdminStaff();
            staff.setUserId(userId);
            staff.setStatus("ACTIVE");
            staff.setTitle("");
            staff.setDepartment("");
            staff.setNote("");
            staff.setOffboardReason("");
            staff.setHandoverNote("");
            staff.setJoinedAt(now);
            staff.setCreatedBy(actorId);
            staff.setCreatedAt(now);
        } else if (wasTerminated) {
            staff.setStatus("ACTIVE");
            staff.setJoinedAt(now);
            staff.setLeftAt(null);
            staff.setOffboardReason("");
            staff.setHandoverNote("");
        } else {
            staff.setStatus("ACTIVE");
            staff.setLeftAt(null);
        }
        if (title != null) staff.setTitle(trimTo(title, 128));
        if (department != null) staff.setDepartment(trimTo(department, 128));
        if (note != null) staff.setNote(trimTo(note, 500));
        staff.setUpdatedBy(actorId);
        staff.setUpdatedAt(now);
        if (isNew) staffMapper.insert(staff);
        else staffMapper.updateById(staff);

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("username", u.getUsername());
        details.put("previousRole", oldRole);
        details.put("systemRole", newRole);
        details.put("title", nonNull(staff.getTitle()));
        details.put("department", nonNull(staff.getDepartment()));
        audit(actorId, "STAFF_ONBOARDED", userId, details);
        return toView(u, staff);
    }

    @Transactional
    public StaffView updateProfile(Long actorId, Long userId, String title, String department, String note, String status) {
        User u = requireUser(userId);
        AdminStaff staff = staffMapper.findByUserId(userId);
        OffsetDateTime now = OffsetDateTime.now();
        boolean created = false;
        if (staff == null) {
            if (!STAFF_ROLES.contains(roleOf(u))) {
                throw new BusinessException(ErrorCode.NOT_FOUND, "该用户不在人员库中");
            }
            staff = new AdminStaff();
            staff.setUserId(userId);
            staff.setStatus("ACTIVE");
            staff.setTitle("");
            staff.setDepartment("");
            staff.setNote("");
            staff.setOffboardReason("");
            staff.setHandoverNote("");
            staff.setJoinedAt(u.getCreatedAt() == null ? now : u.getCreatedAt());
            staff.setCreatedBy(actorId);
            staff.setCreatedAt(now);
            created = true;
        } else if ("TERMINATED".equalsIgnoreCase(staff.getStatus())) {
            throw new BusinessException(ErrorCode.CONFLICT, "已离职人员请重新办理入职");
        }
        if (status != null && !status.isBlank()) {
            String next = status.trim().toUpperCase(Locale.ROOT);
            if (!Set.of("ACTIVE", "ON_LEAVE").contains(next)) {
                throw new BusinessException(ErrorCode.VALIDATION_FAILED, "人员状态只能设为在职或休假；离职请走离职流程");
            }
            staff.setStatus(next);
        }
        if (title != null) staff.setTitle(trimTo(title, 128));
        if (department != null) staff.setDepartment(trimTo(department, 128));
        if (note != null) staff.setNote(trimTo(note, 500));
        staff.setUpdatedBy(actorId);
        staff.setUpdatedAt(now);
        if (created) staffMapper.insert(staff);
        else staffMapper.updateById(staff);
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("username", u.getUsername());
        details.put("status", staff.getStatus());
        details.put("title", nonNull(staff.getTitle()));
        details.put("department", nonNull(staff.getDepartment()));
        audit(actorId, "STAFF_UPDATED", userId, details);
        return toView(u, staff);
    }

    @Transactional
    public StaffView offboard(Long actorId, Long userId, String reason, String handoverNote) {
        if (actorId != null && actorId.equals(userId)) {
            throw new BusinessException(ErrorCode.FORBIDDEN, "不能给自己办理离职");
        }
        User u = requireUser(userId);
        String currentRole = roleOf(u);
        if ("ADMIN".equals(currentRole) && userMapper.countActiveAdmins() <= 1) {
            throw new BusinessException(ErrorCode.CONFLICT, "至少需要保留一名在职管理员");
        }
        AdminStaff staff = staffMapper.findByUserId(userId);
        boolean isStaffRole = STAFF_ROLES.contains(currentRole);
        boolean hasActiveStaffRecord = staff != null && !"TERMINATED".equalsIgnoreCase(staff.getStatus());
        if (!isStaffRole && !hasActiveStaffRecord) {
            throw new BusinessException(ErrorCode.CONFLICT, "该用户不是在职管理员或审核员");
        }
        OffsetDateTime now = OffsetDateTime.now();
        u.setRole("USER");
        bumpSecurityVersion(u);
        u.setUpdatedAt(now);
        userMapper.updateById(u);

        if (staff == null) {
            staff = new AdminStaff();
            staff.setUserId(userId);
            staff.setTitle("ADMIN".equals(currentRole) ? "管理员" : "内容审核员");
            staff.setDepartment("");
            staff.setNote("");
            staff.setJoinedAt(u.getCreatedAt() == null ? now : u.getCreatedAt());
            staff.setCreatedBy(actorId);
            staff.setCreatedAt(now);
        }
        staff.setStatus("TERMINATED");
        staff.setLeftAt(now);
        staff.setOffboardReason(trimTo(reason == null ? "" : reason, 500));
        staff.setHandoverNote(trimTo(handoverNote == null ? "" : handoverNote, 500));
        staff.setUpdatedBy(actorId);
        staff.setUpdatedAt(now);
        if (staff.getId() == null) staffMapper.insert(staff);
        else staffMapper.updateById(staff);

        roleMapper.revokeAllUserRoles(userId);
        invalidateSessions(userId);

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("username", u.getUsername());
        details.put("previousRole", currentRole);
        details.put("reason", nonNull(staff.getOffboardReason()));
        details.put("handoverNote", nonNull(staff.getHandoverNote()));
        audit(actorId, "STAFF_OFFBOARDED", userId, details);
        return toView(u, staff);
    }

    private void outputSafe(List<StaffView> out, User u, AdminStaff s) {
        out.add(toView(u, s));
    }

    private StaffView toView(User u, AdminStaff s) {
        List<String> customRoles = new ArrayList<>();
        List<String> perms = new ArrayList<>();
        try {
            RbacService.UserRbacView rbac = rbacService.getUserRbac(u.getId());
            if (rbac != null) {
                if (rbac.customRoles() != null) customRoles.addAll(rbac.customRoles());
                if (rbac.effectivePermissions() != null) perms.addAll(rbac.effectivePermissions());
            }
        } catch (Exception ignored) {
            try {
                List<RbacRole> roles = roleMapper.findActiveRolesByUserId(u.getId());
                if (roles != null) roles.forEach(r -> customRoles.add(r.getRoleKey()));
            } catch (Exception ignoredAgain) {
                // directory still renders even if RBAC lookup fails
            }
        }
        return new StaffView(
                u.getId(), u.getUsername(), u.getNickname(), roleOf(u),
                effectiveStatus(u, s),
                s == null ? "" : nonNull(s.getTitle()),
                s == null ? "" : nonNull(s.getDepartment()),
                s == null ? "" : nonNull(s.getNote()),
                s == null ? "" : nonNull(s.getOffboardReason()),
                s == null ? "" : nonNull(s.getHandoverNote()),
                s == null ? (u.getCreatedAt() == null ? u.getUpdatedAt() : u.getCreatedAt()) : s.getJoinedAt(),
                s == null ? null : s.getLeftAt(),
                u.getLastLoginAt(), u.getCreatedAt(),
                PiiProtectionService.maskEmail(u.getEmail()), u.getAvatarMediaId(),
                customRoles, perms);
    }

    private User requireUser(Long userId) {
        User u = userId == null ? null : userMapper.selectById(userId);
        if (u == null || u.getDeletedAt() != null) {
            throw new BusinessException(ErrorCode.NOT_FOUND, "用户不存在");
        }
        return u;
    }

    private void bumpSecurityVersion(User u) {
        int ver = u.getSecurityVersion() == null ? 0 : u.getSecurityVersion();
        u.setSecurityVersion(ver + 1);
    }

    private void invalidateSessions(Long userId) {
        if (authStateCache != null) authStateCache.evictUser(userId);
        if (refreshTokenService != null) refreshTokenService.revokeAllForUser(userId);
    }

    private static int countOf(Map<String, Object> counts, String key) {
        if (counts == null) return 0;
        Object v = counts.get(key);
        if (v == null) return 0;
        return v instanceof Number n ? n.intValue() : Integer.parseInt(String.valueOf(v));
    }

    private void audit(Long actorId, String action, Long userId, Map<String, Object> details) {
        if (auditLogService != null) {
            auditLogService.record(actorId, action, "USER", userId, details);
        }
    }

    private static String roleOf(User u) {
        return normalizeRole(u.getRole(), "USER");
    }

    private static String effectiveStatus(User u, AdminStaff s) {
        if (s != null && s.getStatus() != null && !s.getStatus().isBlank()) {
            return s.getStatus().trim().toUpperCase(Locale.ROOT);
        }
        return STAFF_ROLES.contains(roleOf(u)) ? "ACTIVE" : "NOT_STAFF";
    }

    private static String requireStaffRole(String rawRole) {
        String role = normalizeRole(rawRole, "");
        if (!STAFF_ROLES.contains(role)) {
            throw new BusinessException(ErrorCode.VALIDATION_FAILED, "系统角色只能是 ADMIN 或 MODERATOR");
        }
        return role;
    }

    private static String normalizeRole(String rawRole, String fallback) {
        if (rawRole == null || rawRole.isBlank()) return fallback;
        String role = rawRole.trim().toUpperCase(Locale.ROOT);
        return ALL_ROLES.contains(role) ? role : fallback;
    }

    private static String normalizeFilterStatus(String status) {
        if (status == null || status.isBlank()) return "ALL";
        String s = status.trim().toUpperCase(Locale.ROOT);
        if (!FILTER_STATUSES.contains(s)) {
            throw new BusinessException(ErrorCode.VALIDATION_FAILED, "人员状态筛选无效");
        }
        return s;
    }

    private static String normalizeKeyword(String keyword) {
        if (keyword == null) return null;
        String k = keyword.trim();
        return k.isEmpty() ? null : (k.length() > 64 ? k.substring(0, 64) : k);
    }

    private static String trimTo(String v, int max) {
        if (v == null) return "";
        String s = v.trim();
        return s.length() > max ? s.substring(0, max) : s;
    }

    private static String nonNull(String v) {
        return v == null ? "" : v;
    }

    public record StaffView(
            Long id, String username, String nickname, String role,
            String staffStatus, String title, String department, String note,
            String offboardReason, String handoverNote,
            OffsetDateTime joinedAt, OffsetDateTime leftAt,
            OffsetDateTime lastLoginAt, OffsetDateTime createdAt,
            String emailMasked, Long avatarMediaId,
            List<String> customRoles, List<String> effectivePermissions) {}

    public record UserDirectoryView(
            Long id, String username, String nickname, String role, String status,
            String staffStatus, String title, String department,
            String emailMasked, Long avatarMediaId,
            OffsetDateTime lastLoginAt, OffsetDateTime createdAt) {}

    public record StaffOverview(int totalStaff, int activeAdmins, int activeModerators, int onLeave, int terminated) {}
}
