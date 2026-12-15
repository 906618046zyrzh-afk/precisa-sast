import org.apache.ibatis.annotations.Select;
import org.springframework.web.bind.annotation.*;

interface SafeUserMapper {
    @Select("SELECT * FROM users WHERE username = #{name}")
    Object findByName(String name);
}

@RestController
public class MyBatisSafeCtrl {
    private final SafeUserMapper userMapper;
    @GetMapping("/users")
    public Object find(@RequestParam String name) {
        return userMapper.findByName(name);
    }
}
