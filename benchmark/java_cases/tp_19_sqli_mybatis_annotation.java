import org.apache.ibatis.annotations.Select;
import org.springframework.web.bind.annotation.*;

interface UserMapper {
    @Select("SELECT * FROM users ORDER BY ${sort}")
    Object listUsers(String sort);
}

@RestController
public class MyBatisOrderCtrl {
    private final UserMapper userMapper;
    @GetMapping("/users")
    public Object list(@RequestParam String sort) {
        return userMapper.listUsers(sort);
    }
}
