import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/orders")
public class Tp23IdorOrderDetail {
    private OrderRepository orderRepo;

    @GetMapping("/{orderId}")
    public Object getOrder(@PathVariable String orderId) {
        return orderRepo.findById(orderId);
    }
}
