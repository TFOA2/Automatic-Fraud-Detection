from django.contrib.auth.hashers import check_password
from django.contrib.auth import get_user_model
from rest_framework import serializers
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from .models import CustomUser, Transaction, Role
from django.utils.translation import gettext_lazy as _
import logging



logger = logging.getLogger(__name__)


class RoleSerializer(serializers.ModelSerializer):
    class Meta:
        model = Role
        fields = ['id', 'name', 'description']

class CustomUserSerializer(serializers.ModelSerializer):
    role = RoleSerializer(read_only=True)
    role_id = serializers.PrimaryKeyRelatedField(
        queryset=Role.objects.all(),
        source='role',
        write_only=True,
        required=False
    )
    password = serializers.CharField(write_only=True, required=True)

    class Meta:
        model = CustomUser
        fields = [
            'id', 'phone', 'name','password', 
            'role', 'role_id',
            'is_active', 'date_joined'
        ]
        extra_kwargs = {
            'password': {'write_only': True},
        }

    def create(self, validated_data):
        user = CustomUser.objects.create_user(
            phone=validated_data['phone'],
            name=validated_data['name'],
            password=validated_data.get('password'),
            role=validated_data.get('role')
        )
        return user

User = get_user_model()

class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    def validate(self, attrs):
        # Récupération des credentials
        phone = attrs.get('phone', '')
        password = attrs.get('password', '')
        
        # Trouver l'utilisateur
        try:
            user = User.objects.get(phone=phone)
        except User.DoesNotExist:
            raise serializers.ValidationError("No active account found")

        # Vérification manuelle du mot de passe
        if not check_password(password, user.password):
            raise serializers.ValidationError("Invalid password")

        # Génération du token si tout est valide
        refresh = self.get_token(user)
        
        return {
            'refresh': str(refresh),
            'access': str(refresh.access_token),
            'user': CustomUserSerializer(user).data
        }


class TransactionSerializer(serializers.ModelSerializer):
    origin = CustomUserSerializer(read_only=True)
    origin_id = serializers.PrimaryKeyRelatedField(
        queryset=CustomUser.objects.all(),
        source='origin',
        write_only=True,
        required=False
    )
    
    destination = CustomUserSerializer(read_only=True)
    destination_id = serializers.PrimaryKeyRelatedField(
        queryset=CustomUser.objects.all(),
        source='destination',
        write_only=True,
        required=False,
        allow_null=True
    )

    class Meta:
        model = Transaction
        fields = [
            'reference', 'type', 'step', 'amount',
            'oldbalanceOrg', 'newbalanceOrig',
            'oldbalanceDest', 'newbalanceDest',
            'result_predicted', 'confidence_score',
            'date_enregistrement', 'is_verified',
            'fraud_flag_reason', 'origin', 'origin_id',
            'destination', 'destination_id'
        ]
        read_only_fields = [
            'reference', 'oldbalanceOrg', 'newbalanceOrig',
            'oldbalanceDest', 'newbalanceDest', 'date_enregistrement',
            'result_predicted', 'confidence_score', 'is_verified',
            'fraud_flag_reason'
        ]

    def validate(self, data):
        # Récupère la requête depuis le contexte
        request = self.context.get('request')
        
        # 1. Validation de l'origine
        if 'origin' not in data:
            if request and hasattr(request, 'user'):
                data['origin'] = request.user
            else:
                raise serializers.ValidationError(
                    "L'utilisateur n'est pas authentifié."
                )
        
        # 2. Validation du type pour les mises à jour
        if self.instance and 'type' in data and data['type'] != self.instance.type:
            raise serializers.ValidationError(
                "Vous ne pouvez pas changer le type de transaction."
            )
        
        # 3. Validation du montant
        if 'amount' in data and data['amount'] <= 0:
            raise serializers.ValidationError(
                "Le montant doit être positif."
            )
            
        # 4. Validation spécifique pour les transferts
        if data.get('type') == 'TRANSFER' and 'destination' not in data:
            raise serializers.ValidationError(
                "Un transfert nécessite un destinataire."
            )
            
        # 5. Vérification du solde pour les débits
        if data.get('type') in ['CASH_OUT', 'TRANSFER', 'PAYMENT', 'DEBIT']:
            origin = data.get('origin', request.user if request else None)
            if origin and origin.solde < data.get('amount', 0):
                raise serializers.ValidationError(
                    "Solde insuffisant pour effectuer cette transaction."
                )
        
        return data

class TransactionFraudCheckSerializer(serializers.Serializer):
    transaction_id = serializers.CharField()
    is_fraud = serializers.BooleanField()
    confidence_score = serializers.FloatField(min_value=0, max_value=1)
    reason = serializers.CharField(required=False, allow_blank=True)