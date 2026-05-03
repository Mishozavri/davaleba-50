from django.utils.http import urlsafe_base64_encode
from django.utils.encoding import force_bytes
from django.utils import timezone
from datetime import timedelta
import random
from django.core.mail import send_mail
from django.conf import settings
from .models import PasswordResetToken, PasswordResetOTP

def generate_token_for_user(user, lifetime_minutes=60):
    expires_at = timezone.now() + timedelta(minutes=lifetime_minutes)
    token_obj = PasswordResetToken.objects.create(user=user, expires_at=expires_at)
    return token_obj.token

def send_reset_email(user, token):
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    reset_link = f"http://example.com/reset/{uid}/{token}/"  # შეცვალე შენი frontend URL-ით
    subject = "Password Reset Request"
    message = f"Use this link to reset your password:\n{reset_link}\nIf you didn't request this, ignore this email."
    send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [user.email])

def generate_otp_code():
    return f"{random.randint(100000, 999999)}"

def send_otp_email(user, code):
    subject = "Your OTP Code for Password Reset"
    message = f"Your OTP code is: {code}\nThis code will expire in 10 minutes."
    send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [user.email])


from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import AllowAny
from rest_framework import status
from django.db import transaction
from .serializers import (
    PasswordResetRequestSerializer, PasswordResetConfirmSerializer,
    PasswordResetOTPRequestSerializer, PasswordResetOTPConfirmSerializer
)
from django.contrib.auth.models import User
from .models import PasswordResetOTP
from .utils import generate_token_for_user, send_reset_email, generate_otp_code, send_otp_email
from django.utils import timezone
from datetime import timedelta

class PasswordResetRequestView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data['email']

        try:
            user = User.objects.get(email=email)
            token = generate_token_for_user(user)
            send_reset_email(user, token)
        except User.DoesNotExist:
            pass  # არ ვამჟღავნებთ არსებობს თუ არა user

        return Response({"detail": "If an account with this email exists, you will receive password reset instructions."}, status=status.HTTP_200_OK)

class PasswordResetConfirmView(APIView):
    permission_classes = [AllowAny]

    @transaction.atomic
    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        user = serializer.validated_data['user']
        token_obj = serializer.validated_data['token_obj']
        new_password = serializer.validated_data['new_password']

        user.set_password(new_password)
        user.save()

        token_obj.used = True
        token_obj.save()

        return Response({"detail": "Password has been reset successfully."}, status=status.HTTP_200_OK)

class PasswordResetOTPRequestView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = PasswordResetOTPRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data['email']

        try:
            user = User.objects.get(email=email)
            #Invalidate old unused OTPs
            PasswordResetOTP.objects.filter(user=user, used=False).update(used=True)
            code = generate_otp_code()
            expires_at = timezone.now() + timedelta(minutes=10)
            PasswordResetOTP.objects.create(user=user, code=code, expires_at=expires_at)
            send_otp_email(user, code)
        except User.DoesNotExist:
            pass

        return Response({"detail": "If an account with this email exists, you will receive an OTP code."}, status=status.HTTP_200_OK)

class PasswordResetOTPConfirmView(APIView):
    permission_classes = [AllowAny]

    @transaction.atomic
    def post(self, request):
        serializer = PasswordResetOTPConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        user = serializer.validated_data['user']
        otp_obj = serializer.validated_data['otp_obj']
        new_password = serializer.validated_data['new_password']

        user.set_password(new_password)
        user.save()

        otp_obj.used = True
        otp_obj.save()

        return Response({"detail": "Password has been reset successfully."}, status=status.HTTP_200_OK)
