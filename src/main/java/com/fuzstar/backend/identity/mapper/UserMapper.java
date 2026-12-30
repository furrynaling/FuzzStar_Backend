package com.fuzstar.backend.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.fuzstar.backend.identity.model.User;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;
import java.util.Map;

@Mapper
public interface UserMapper extends BaseMapper<User> {
    @Select("SELECT * FROM users WHERE LOWER(email) = LOWER(#{email}) AND deleted_at IS NULL LIMIT 1")
    User findByEmailActive(@Param("email") String email);

    @Select("SELECT * FROM users WHERE LOWER(username) = LOWER(#{username}) AND deleted_at IS NULL LIMIT 1")
    User findByUsernameActive(@Param("username") String username);

    @Update("UPDATE users SET security_version = security_version + 1, updated_at = NOW() WHERE id = #{userId}")
    int incrementSecurityVersion(@Param("userId") Long userId);

    @Select("""
            SELECT COUNT(*) FROM users u
            LEFT JOIN admin_staff s ON s.user_id = u.id
            WHERE u.deleted_at IS NULL AND u.status = 'ACTIVE'
              AND UPPER(COALESCE(u.role, 'USER')) = 'ADMIN'
              AND COALESCE(s.status, 'ACTIVE') = 'ACTIVE'
            """)
    int countActiveAdmins();

    @Select("""
            SELECT
              COUNT(*) FILTER (WHERE t.st <> 'TERMINATED') AS "totalStaff",
              COUNT(*) FILTER (WHERE t.st = 'ACTIVE' AND t.role = 'ADMIN') AS "activeAdmins",
              COUNT(*) FILTER (WHERE t.st = 'ACTIVE' AND t.role = 'MODERATOR') AS "activeModerators",
              COUNT(*) FILTER (WHERE t.st = 'ON_LEAVE') AS "onLeave",
              COUNT(*) FILTER (WHERE t.st = 'TERMINATED') AS "terminated"
            FROM (
              SELECT UPPER(COALESCE(u.role, 'USER')) AS role,
                     COALESCE(s.status, CASE WHEN UPPER(COALESCE(u.role, 'USER')) IN ('ADMIN', 'MODERATOR') THEN 'ACTIVE' ELSE 'TERMINATED' END) AS st
              FROM users u
              LEFT JOIN admin_staff s ON s.user_id = u.id
              WHERE u.deleted_at IS NULL
                AND (UPPER(COALESCE(u.role, 'USER')) IN ('ADMIN', 'MODERATOR') OR s.id IS NOT NULL)
            ) t
            """)
    Map<String, Object> staffOverviewCounts();

    @Select("""
            <script>
            SELECT * FROM users
            WHERE deleted_at IS NULL
            <if test="activeOnly">
              AND status = 'ACTIVE'
            </if>
            <if test="keyword != null and keyword != ''">
              AND (
                CAST(id AS TEXT) = #{keyword}
                OR LOWER(username) LIKE CONCAT('%', LOWER(#{keyword}), '%')
                OR LOWER(COALESCE(nickname, '')) LIKE CONCAT('%', LOWER(#{keyword}), '%')
                OR LOWER(COALESCE(email, '')) LIKE CONCAT('%', LOWER(#{keyword}), '%')
              )
            </if>
            ORDER BY CASE UPPER(COALESCE(role, 'USER')) WHEN 'ADMIN' THEN 0 WHEN 'MODERATOR' THEN 1 ELSE 2 END,
                     id DESC
            LIMIT #{limit}
            </script>
            """)
    List<User> searchDirectory(@Param("keyword") String keyword,
                               @Param("activeOnly") boolean activeOnly,
                               @Param("limit") int limit);

    @Select("""
            <script>
            SELECT u.* FROM users u
            LEFT JOIN admin_staff s ON s.user_id = u.id
            WHERE u.deleted_at IS NULL
              AND (UPPER(COALESCE(u.role, 'USER')) IN ('ADMIN', 'MODERATOR') OR s.id IS NOT NULL)
            <if test="keyword != null and keyword != ''">
              AND (
                CAST(u.id AS TEXT) = #{keyword}
                OR LOWER(u.username) LIKE CONCAT('%', LOWER(#{keyword}), '%')
                OR LOWER(COALESCE(u.nickname, '')) LIKE CONCAT('%', LOWER(#{keyword}), '%')
              )
            </if>
            <if test="status != null and status != '' and status != 'ALL'">
              AND COALESCE(s.status, CASE WHEN UPPER(COALESCE(u.role, 'USER')) IN ('ADMIN', 'MODERATOR') THEN 'ACTIVE' ELSE 'TERMINATED' END) = #{status}
            </if>
            ORDER BY CASE WHEN COALESCE(s.status, 'ACTIVE') = 'TERMINATED' THEN 1 ELSE 0 END,
                     CASE UPPER(COALESCE(u.role, 'USER')) WHEN 'ADMIN' THEN 0 WHEN 'MODERATOR' THEN 1 ELSE 2 END,
                     u.id
            LIMIT #{limit}
            </script>
            """)
    List<User> listStaffUsers(@Param("keyword") String keyword,
                              @Param("status") String status,
                              @Param("limit") int limit);
}
