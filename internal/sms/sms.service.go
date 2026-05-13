package sms

import (
	
	"context"
	"net/url"
    "strings"
	"fmt"
	"io"
	"net/http"
	"os"
)

// SMSSender is a stub — swap with Africa's Talking or any SMS provider later
type SMSSender struct{}

type SMSRespose struct {
	StatusCode int    `json:"statusCode"`
	Message    string `json:"message"`
}

func NewSMSSender() *SMSSender {
	return &SMSSender{}
}

//SendSMS via true africa
func SendSMS(ctx context.Context, phone, message string) (SMSRespose, error) {
    client := &http.Client{}

    apiUrl := "https://api.africastalking.com/version1/messaging"

    username := os.Getenv("AFRICAS_TALKING_USERNAME")
    apiKey := os.Getenv("AFRICAS_TALKING_API_KEY")

    // ✅ Use form data, not JSON
    formData := url.Values{}
    formData.Set("username", username)
    formData.Set("to", phone)
    formData.Set("message", message)

    req, err := http.NewRequest("POST", apiUrl, strings.NewReader(formData.Encode()))
    if err != nil {
        return SMSRespose{}, err
    }

    //Content-Type must be form-urlencoded
    req.Header.Set("Accept", "application/json")
    req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
    req.Header.Set("apiKey", apiKey)

    resp, err := client.Do(req)
    if err != nil {
        return SMSRespose{}, err
    }
    defer resp.Body.Close()

    body, err := io.ReadAll(resp.Body)
    if err != nil {
        return SMSRespose{}, err
    }

    if resp.StatusCode != http.StatusCreated {  //AT returns 201, not 200
        return SMSRespose{}, fmt.Errorf("SMS error: %s - %s", resp.Status, string(body))
    }

    return SMSRespose{
        StatusCode: resp.StatusCode,
        Message:    string(body),
    }, nil
}


func (s *SMSSender) Send(ctx context.Context, phone, message string) error {
    fmt.Printf("[SMS STUB] Sending OTP %s to %s\n", message, phone)
    
    response, err := SendSMS(ctx, phone, message)
    if err != nil {
        return err
    }

    //Check for 201, not 200
    if response.StatusCode != http.StatusCreated {
        return fmt.Errorf("failed to send OTP SMS: %s", response.Message)
    }

    return nil
}