#include <rclcpp/rclcpp.hpp>
#include <std_msgs/msg/string.hpp>
#include <memory>
#include <functional>
#include <string>

class FeedbackloopNode:public rclcpp::Node
{
    public:
        FeedbackloopNode():Node("feedback_loop_node")
        {
            publish_validated=this->create_publisher<std_msgs::msg::String>(
                "/validated_msg",
                10
            );
            subscribe_validated=this->create_subscription<std_msgs::msg::String>(
                "/validated_msg",
                10,
                std::bind(&FeedbackloopNode::callback_A,this,std::placeholders::_1)
            );
            subscribe_input=this->create_subscription<std_msgs::msg::String>(
                "/input_msg",
                10,
                std::bind(&FeedbackloopNode::callback_B,this,std::placeholders::_1)
            );

            RCLCPP_INFO(get_logger(),"feedback_loop_node started");
        }
    private:
    void callback_A(const std_msgs::msg::String::SharedPtr msg)
        {
            RCLCPP_INFO(this->get_logger(), "Callback A received validated_msg : %s",msg->data.c_str());
            //조작된 동작 : 받은 메시지를 다시 publish
            if(msg->data.find("[Repub]")!=std::string::npos) //무한 루프 방지. 10번 반복시 중지
            {
                loop_count++;
                if(loop_count>=10){
                    RCLCPP_WARN(this->get_logger(), "Feedback loop stopped after 10 iterations");
                    return;
                }
            }
            std_msgs::msg::String new_msg;
            new_msg.data = "[Repub]" + msg->data;
            publish_validated->publish(new_msg);
            RCLCPP_WARN(this->get_logger(), "Callback A republished validated_msg : %s",new_msg.data.c_str());
        }
        void callback_B(const std_msgs::msg::String::SharedPtr msg)
        {
            RCLCPP_INFO(this->get_logger(), "Callback B received input_msg : %s",msg->data.c_str());
            std_msgs::msg::String input_msg;
            input_msg.data = "[Validated] " + msg->data;

            publish_validated->publish(input_msg);

            RCLCPP_INFO(this->get_logger(), "Callback B published validated_msg");

        }
        int loop_count=0;
        rclcpp::Publisher<std_msgs::msg::String>::SharedPtr publish_validated;
        rclcpp::Subscription<std_msgs::msg::String>::SharedPtr subscribe_validated;
        rclcpp::Subscription<std_msgs::msg::String>::SharedPtr subscribe_input;
};
int main(int argc, char * argv[])
{
    rclcpp::init(argc, argv);
    auto node = std::make_shared<FeedbackloopNode>();

    rclcpp::spin(node);

    rclcpp::shutdown();
    return 0;
}