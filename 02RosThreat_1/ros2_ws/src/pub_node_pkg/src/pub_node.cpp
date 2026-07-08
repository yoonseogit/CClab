#include <iostream>
#include <memory>
#include <string>

#include "rclcpp/rclcpp.hpp"
#include "std_msgs/msg/string.hpp"

class PubNode : public rclcpp::Node
{
public:
  PubNode()
  : Node("pub_node")
  {
    publisher_ = create_publisher<std_msgs::msg::String>("/input_msg", 10);
    input_timer_ = create_wall_timer(
      std::chrono::milliseconds(500),
      std::bind(&PubNode::input_callback, this));

    RCLCPP_INFO(get_logger(), "pub_node started");
  }

  __attribute__((noinline)) void input_callback()
  {
    std::string path;

    std::cout << "msg: " << std::flush;
    if (!std::getline(std::cin, path)) {
      rclcpp::shutdown();
      return;
    }

    if (path.empty()) {
      return;
    }

    std_msgs::msg::String msg;
    msg.data = path;
    publisher_->publish(msg);
    RCLCPP_INFO(get_logger(), "published msg: %s", path.c_str());
  }

private:
  rclcpp::Publisher<std_msgs::msg::String>::SharedPtr publisher_;
  rclcpp::TimerBase::SharedPtr input_timer_;
};

int main(int argc, char * argv[])
{
  rclcpp::init(argc, argv);
  rclcpp::spin(std::make_shared<PubNode>());
  rclcpp::shutdown();
  return 0;
}
