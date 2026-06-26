#include <fstream>
#include <memory>
#include <string>

#include "rclcpp/rclcpp.hpp"
#include "std_msgs/msg/string.hpp"

class FileReaderNode : public rclcpp::Node
{
public:
  FileReaderNode()
  : Node("file_reader_node")
  {
    user_subscription_ = create_subscription<std_msgs::msg::String>(
      "/file_path",
      10,
      std::bind(&FileReaderNode::read_user_file_callback, this, std::placeholders::_1));

    fixed_subscription_ = create_subscription<std_msgs::msg::String>(
      "/file_path",
      10,
      std::bind(&FileReaderNode::read_fixed_file_callback, this, std::placeholders::_1));

    RCLCPP_INFO(get_logger(), "file_reader_node started");
  }

  __attribute__((noinline)) void read_user_file_callback(const std_msgs::msg::String::SharedPtr msg)
  {
    RCLCPP_INFO(get_logger(), "reader received file path: %s", msg->data.c_str());
    read_file(msg->data, "user");
  }

  __attribute__((noinline)) void read_fixed_file_callback(const std_msgs::msg::String::SharedPtr msg)
  {
    (void)msg;
    read_file("/tmp/ros2_lsm_fixed.txt", "fixed");
  }

private:
  void read_file(const std::string & path, const char * label)
  {
    std::ifstream file(path);
    if (!file.is_open()) {
      RCLCPP_WARN(get_logger(), "%s open failed: %s", label, path.c_str());
      return;
    }

    std::string content;
    std::getline(file, content);
    RCLCPP_INFO(get_logger(), "%s read %s: %s", label, path.c_str(), content.c_str());
  }

  rclcpp::Subscription<std_msgs::msg::String>::SharedPtr user_subscription_;
  rclcpp::Subscription<std_msgs::msg::String>::SharedPtr fixed_subscription_;
};

int main(int argc, char * argv[])
{
  rclcpp::init(argc, argv);
  rclcpp::spin(std::make_shared<FileReaderNode>());
  rclcpp::shutdown();
  return 0;
}
