callback B가 /input_msg 토픽으로부터 메시지를 받으면 메시지를 검증 후 /validated_msg로 발행
callback A가 /validated_msg로 부터 검증된 메시지를 받으면 출력.
    callback A가 조작되어 /validated_msg로 메시지를 발행
