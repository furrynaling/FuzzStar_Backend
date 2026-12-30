package com.fuzstar.backend.staff.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.fuzstar.backend.staff.model.AdminStaff;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface AdminStaffMapper extends BaseMapper<AdminStaff> {

    @Select("SELECT * FROM admin_staff WHERE user_id = #{userId} LIMIT 1")
    AdminStaff findByUserId(@Param("userId") Long userId);
}
