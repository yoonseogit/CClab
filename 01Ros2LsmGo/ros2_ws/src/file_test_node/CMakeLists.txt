cmake_minimum_required(VERSION 3.8)
project(file_test_node)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -g -O0)
endif()

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(std_msgs REQUIRED)

add_executable(file_path_publisher src/file_path_publisher.cpp)
ament_target_dependencies(file_path_publisher rclcpp std_msgs)

add_executable(file_reader_node src/file_reader_node.cpp)
ament_target_dependencies(file_reader_node rclcpp std_msgs)

install(TARGETS file_path_publisher file_reader_node
  DESTINATION lib/${PROJECT_NAME})

ament_package()
