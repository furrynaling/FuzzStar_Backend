package com.fuzstar.backend.staff.controller;

import com.fuzstar.backend.common.api.ApiResponse;
import com.fuzstar.backend.staff.service.AdminStaffService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/admin/users")
@PreAuthorize("hasRole('ADMIN')")
@Tag(name = "Admin - User Directory Lookup")
public class AdminUserDirectoryController {

    private final AdminStaffService staffService;

    public AdminUserDirectoryController(AdminStaffService staffService) {
        this.staffService = staffService;
    }

    @GetMapping("/search")
    @Operation(summary = "Search users by exact userId, username, nickname or email (masked result)")
    public ApiResponse<List<AdminStaffService.UserDirectoryView>> search(
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false, defaultValue = "20") int limit) {
        return ApiResponse.ok(staffService.searchUsers(keyword, limit));
    }

    @GetMapping("/{userId}")
    @Operation(summary = "Get one user directory profile including staff status and roles")
    public ApiResponse<AdminStaffService.StaffView> detail(@PathVariable Long userId) {
        return ApiResponse.ok(staffService.detail(userId));
    }
}
