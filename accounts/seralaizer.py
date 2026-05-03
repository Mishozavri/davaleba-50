from rest_framework import serializers
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.models import User
from django.utils.http import urlsafe_base64_decode
from django.utils.encoding import force_str

class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()

class PasswordResetConfirmSerializer(serializers.Serializer):
    uid = serializers.CharField()
    token = serializers.UUIDField()
    new_password = serializers.CharField(write_only=True)

    def validate_new_password(self, value):
        validate_password(value)
        return value

    def validate(self, data):
        try:
            uid = force_str(urlsafe_base64_decode(data['uid']))
            user = User.objects.get(pk=uid)
        except (User.DoesNotExist, ValueError, TypeError):
            raise serializers.ValidationError("Invalid uid")

        from .models import PasswordResetToken
        try:
            token_obj = PasswordResetToken.objects.get(user=user, token=data['token'])
        except PasswordResetToken.DoesNotExist:
            raise serializers.ValidationError("Invalid token")

        if not token_obj.is_valid():
            raise serializers.ValidationError("Token is expired or already used")

        data['user'] = user
        data['token_obj'] = token_obj
        return data

class PasswordResetOTPRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()

class PasswordResetOTPConfirmSerializer(serializers.Serializer):
    email = serializers.EmailField()
    code = serializers.CharField(max_length=6)
    new_password = serializers.CharField(write_only=True)

    def validate_new_password(self, value):
        validate_password(value)
        return value

    def validate(self, data):
        from .models import PasswordResetOTP
        try:
            user = User.objects.get(email=data['email'])
        except User.DoesNotExist:
            raise serializers.ValidationError("Invalid email or code")

        try:
            otp_obj = PasswordResetOTP.objects.filter(user=user, code=data['code'], used=False).latest('created_at')
        except PasswordResetOTP.DoesNotExist:
            raise serializers.ValidationError("Invalid email or code")

        if not otp_obj.is_valid():
            raise serializers.ValidationError("Code is expired or already used")

        data['user'] = user
        data['otp_obj'] = otp_obj
        return data
