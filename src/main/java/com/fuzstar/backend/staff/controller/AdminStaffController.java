package com.fuzstar.backend.staff.controller;

import com.fuzstar.backend.common.api.ApiResponse;
import com.fuzstar.backend.common.ratelimit.RateLimit;
import com.fuzstar.backend.security.auth.AuthPrincipal;
import com.fuzstar.backend.staff.service.AdminStaffService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/admin/staff")
@PreAuthorize("hasRole('ADMIN')")
@Tag(name = "Admin - Staff / Mini ERP Directory")
public class AdminStaffController {

    private final AdminStaffService staffService;

    public AdminStaffController(AdminStaffService staffService) {
        this.staffService = staffService;
    }

    @GetMapping
    @Operation(summary = "List administrators and moderators with staff profile and status")
    public ApiResponse<List<AdminStaffService.StaffView>> list(
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false, defaultValue = "ALL") String status,
            @RequestParam(required = false, defaultValue = "100") int limit) {
        return ApiResponse.ok(staffService.list(keyword, status, limit));
    }

    @GetMapping("/overview")
    @Operation(summary = "Staff roster summary counts for the ERP overview")
    public ApiResponse<AdminStaffService.StaffOverview> overview() {
        return ApiResponse.ok(staffService.overview());
    }

    @GetMapping("/candidates")
    @Operation(summary = "Search user accounts by userId, username, nickname or email for onboarding")
    public ApiResponse<List<AdminStaffService.UserDirectoryView>> candidates(
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false, defaultValue = "20") int limit) {
        return ApiResponse.ok(staffService.searchCandidates(keyword, limit));
    }

    @GetMapping("/{userId}")
    @Operation(summary = "Get one staff profile with roles and effective permissions")
    public ApiResponse<AdminStaffService.StaffView> detail(@PathVariable Long userId) {
        return ApiResponse.ok(staffService.detail(userId));
    }

    @PostMapping
    @RateLimit(configKey = "ratelimit.write_per_minute")
    @Operation(summary = "Onboard an existing user as ADMIN or MODERATOR")
    public ApiResponse<AdminStaffService.StaffView> onboard(
            @AuthenticationPrincipal AuthPrincipal principal,
            @Valid @RequestBody OnboardRequest req) {
        return ApiResponse.ok(staffService.onboard(principal == null ? null : principal.userId(),
                req.userId(), req.systemRole(), req.title(), req.department(), req.note()));
    }

    @PutMapping("/{userId}")
    @RateLimit(configKey = "ratelimit.write_per_minute")
    @Operation(summary = "Update staff title, department, note or on-leave status")
    public ApiResponse<AdminStaffService.StaffView> update(
            @AuthenticationPrincipal AuthPrincipal principal,
            @PathVariable Long userId,
            @Valid @RequestBody UpdateStaffRequest req) {
        return ApiResponse.ok(staffService.updateProfile(principal == null ? null : principal.userId(),
                userId, req.title(), req.department(), req.note(), req.status()));
    }

    @PostMapping("/{userId}/offboard")
    @RateLimit(configKey = "ratelimit.write_per_minute")
    @Operation(summary = "Offboard a staff member: demote to USER, revoke custom roles and active sessions")
    public ApiResponse<AdminStaffService.StaffView> offboard(
            @AuthenticationPrincipal AuthPrincipal principal,
            @PathVariable Long userId,
            @Valid @RequestBody(required = false) OffboardRequest req) {
        return ApiResponse.ok(staffService.offboard(principal == null ? null : principal.userId(), userId,
                req == null ? null : req.reason(), req == null ? null : req.handoverNote()));
    }

    public record OnboardRequest(
            @NotNull Long userId,
            @NotBlank @Size(max = 32) String systemRole,
            @Size(max = 128) String title,
            @Size(max = 128) String department,
            @Size(max = 500) String note) {}

    public record UpdateStaffRequest(
            @Size(max = 128) String title,
            @Size(max = 128) String department,
            @Size(max = 500) String note,
            @Size(max = 20) String status) {}

    public record OffboardRequest(
            @Size(max = 500) String reason,
            @Size(max = 500) String handoverNote) {}
}
